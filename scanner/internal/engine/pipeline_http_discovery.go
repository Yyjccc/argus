package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/TokEat/argus/scanner/ddout"
	"github.com/TokEat/argus/scanner/internal/scanner/discovery"
	"github.com/TokEat/argus/scanner/internal/scanner/portscan"
	"github.com/TokEat/argus/scanner/internal/scanner/protocol"
	"github.com/TokEat/argus/scanner/internal/scanner/web"
	"github.com/TokEat/argus/scanner/utils"
	"github.com/TokEat/argus/shared/proto/go/scanplan"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx/runner"
)

func (p *Pipeline) runHTTPProbe(ctx *ScanContext, cfg *Config, urls []string, webRuntime *web.Runtime) error {
	parent := pipelineHTTPProbeContext(ctx)
	session := newHTTPProbeSession(parent, cfg.WebTimeout, pipelineHTTPURLVisits(ctx))
	if session == nil {
		return errors.New("http probe session factory returned nil")
	}
	defer session.Close()

	results := httpProbeResults{
		emit:      webRuntime.URLCallback,
		responses: make(map[httpProbeEndpoint]struct{}),
	}
	session.CallHTTPx(urls, results.observe, cfg.HTTPProxy, cfg.WebThreads)
	if err := p.probeRedirectLocations(ctx, cfg, webRuntime, session, results.observe); err != nil {
		return err
	}
	if parent.Err() == nil {
		results.flush()
	}
	return session.Err()
}

func completeHTTPProbePhase(ctx *ScanContext, probeErr error) (bool, error) {
	if probeErr == nil {
		if err := checkPipelineCancelled(ctx); err != nil {
			return false, err
		}
		emitPhase(ctx, PhaseHTTPProbe, "end", "")
		return true, nil
	}
	if ctx != nil && ctx.Ctx != nil && ctx.Ctx.Err() != nil {
		return false, probeErr
	}
	if errors.Is(probeErr, context.DeadlineExceeded) {
		if httpProbeHasURLEvidence(ctx) {
			if err := checkPipelineCancelled(ctx); err != nil {
				return false, err
			}
			// Keep the pipeline going for targets that already produced HTTP
			// evidence, but mark the phase failed so unprobed targets are not
			// recorded as reusable negative coverage.
			emitPhase(ctx, PhaseHTTPProbe, "failed", "target HTTP budget exhausted")
			return true, nil
		}
		emitPhase(ctx, PhaseHTTPProbe, "failed", "target HTTP budget exhausted")
		return false, nil
	}
	return false, probeErr
}

func httpProbeHasURLEvidence(ctx *ScanContext) bool {
	if ctx == nil {
		return false
	}
	return len(ctx.URLMap) > 0
}

func completeHTTPDependentPhase(ctx *ScanContext, phase string, httpProbeComplete bool) {
	if httpProbeComplete || httpProbeHasURLEvidence(ctx) {
		emitPhase(ctx, phase, "end", "")
		return
	}
	emitPhase(ctx, phase, "skipped", "upstream HTTP probe incomplete")
}

func (p *Pipeline) probeRedirectLocations(ctx *ScanContext, cfg *Config, webRuntime *web.Runtime, session httpProbeSession, onResult func(runner.Result)) error {
	const maxRedirectLocationPasses = 4

	for pass := 0; pass < maxRedirectLocationPasses; pass++ {
		if err := checkPipelineCancelled(ctx); err != nil {
			return err
		}

		redirectURLs := webRuntime.DrainRedirectURLs()
		if len(redirectURLs) == 0 {
			return nil
		}

		gologger.AuditTimeLogger("[HTTPProbe] redirect pass=%d targets=%d follow_host_redirects=true", pass+1, len(redirectURLs))
		session.CallHTTPxFollowHostRedirects(redirectURLs, onResult, cfg.HTTPProxy, cfg.WebThreads)
	}
	return nil
}

var (
	probeARP  = discovery.ProbeARP
	probeICMP = discovery.CheckLive
	probeTCP  = func(ips []string, timeout, threads, threshold int, emit func(ddout.OutputMessage)) []string {
		return discovery.HostsFromIPPorts(portscan.ScanTCP(ips, discovery.TCPProbePorts, timeout, threads, threshold, false, false, 0, emit, nil))
	}
	probeUDP      = discovery.ProbeUDP
	localLinkNets = discovery.LocalIPv4Nets
	mapIntranet   = discovery.MapIntranet
)

func runStandaloneTrace(ctx *ScanContext, cfg Config, emit func(ddout.OutputMessage)) error {
	if err := checkPipelineCancelled(ctx); err != nil {
		return err
	}
	hosts := discovery.HostsFromTraceTargets(cfg.Targets)
	if len(hosts) == 0 {
		gologger.Info().Msg("内网路径探测：没有可用的 IPv4 目标，已跳过")
		return nil
	}
	mapIntranet(hosts, emit)
	return checkPipelineCancelled(ctx)
}

func protocolPhaseUDPHosts(confirmedAlive []string) []string {
	return protocol.UDPIdentifyHosts(confirmedAlive, nil)
}

func discoverLiveHosts(ctx *ScanContext, cfg Config, ips []string, emit func(ddout.OutputMessage)) (icmpAlive, extraAlive []string) {
	icmpAlive = checkpointAliveHosts(ctx, scanplan.StageICMPDiscovery)
	extraAlive = checkpointAliveHosts(ctx, scanplan.StageTCPLiveness)
	if len(ips) == 0 {
		return icmpAlive, extraAlive
	}

	doICMP := !cfg.NoICMPPing && resumeStageEnabled(ctx, scanplan.StageICMPDiscovery)
	doTCP := resumeStageEnabled(ctx, scanplan.StageTCPLiveness)
	onLink, _ := discovery.Partition(ips, localLinkNets())
	needARP := len(onLink) > 0 && (doICMP || ((cfg.TCPPing || cfg.UDPPing) && doTCP) || cfg.UDPPing)

	if doICMP {
		emitPhase(ctx, PhaseICMP, "start", fmt.Sprintf("%d ips", len(ips)))
		var arpAlive []string
		if needARP {
			gologger.Info().Msg("ARP存活探测")
			arpAlive, _ = probeARP(onLink, emit)
		}
		icmpTargets := discovery.Difference(ips, arpAlive)
		var icmpOnly []string
		if len(icmpTargets) > 0 {
			icmpOnly = probeICMP(icmpTargets, false, emit)
		}
		icmpAlive = discovery.Union(arpAlive, icmpOnly)
		emitPhase(ctx, PhaseICMP, "end", fmt.Sprintf("%d alive", len(icmpAlive)))
		if remaining := discovery.Difference(ips, icmpAlive); doTCP && len(remaining) > 0 {
			extraAlive = runTCPLiveness(ctx, cfg, remaining, extraAlive, emit)
		}
	} else if cfg.TCPPing && doTCP {
		emitPhase(ctx, PhaseTCPPing, "start", fmt.Sprintf("%d ips", len(ips)))
		if needARP {
			gologger.Info().Msg("ARP存活探测")
			arpAlive, _ := probeARP(onLink, emit)
			icmpAlive = discovery.Union(icmpAlive, arpAlive)
		}
		gologger.Info().Msg("TCP存活探测")
		uncheck := discovery.Difference(ips, icmpAlive)
		if len(uncheck) > 0 {
			extraAlive = discovery.Union(extraAlive, probeTCP(uncheck, cfg.TCPPortScanTimeout, cfg.TCPPortScanThreads, cfg.PortsThreshold, emit))
		}
		emitPhase(ctx, PhaseTCPPing, "end", fmt.Sprintf("%d alive", len(extraAlive)))
	} else if needARP {
		gologger.Info().Msg("ARP存活探测")
		arpAlive, _ := probeARP(onLink, emit)
		icmpAlive = discovery.Union(icmpAlive, arpAlive)
	}

	if cfg.UDPPing {
		remaining := discovery.Difference(ips, discovery.Union(icmpAlive, extraAlive))
		if len(remaining) > 0 {
			gologger.Info().Msg("UDP存活探测")
			wait := time.Duration(cfg.TCPPortScanTimeout) * time.Second
			if wait <= 0 {
				wait = time.Second
			}
			extraAlive = discovery.Union(extraAlive, probeUDP(remaining, wait, cfg.TCPPortScanThreads, emit))
		}
	}
	return icmpAlive, extraAlive
}

func runTCPLiveness(ctx *ScanContext, cfg Config, uncheck, tcpAlive []string, emit func(ddout.OutputMessage)) []string {
	emitPhase(ctx, PhaseTCPPing, "start", fmt.Sprintf("%d ips", len(uncheck)))
	gologger.Info().Msg("TCP存活探测")
	if len(uncheck) > 0 {
		tcpAlive = discovery.Union(tcpAlive, probeTCP(uncheck, cfg.TCPPortScanTimeout, cfg.TCPPortScanThreads, cfg.PortsThreshold, emit))
	}
	emitPhase(ctx, PhaseTCPPing, "end", fmt.Sprintf("%d alive", len(tcpAlive)))
	return tcpAlive
}

// estimateIPCount 估算目标 IP 数量，用于决定是否做存活探测。
func estimateIPCount(targets []string) int {
	count := 0
	for _, t := range targets {
		t = strings.TrimSpace(t)
		if strings.Contains(t, "/") {
			_, cidr, err := net.ParseCIDR(t)
			if err == nil {
				ones, bits := cidr.Mask.Size()
				if bits == 32 && ones >= 0 {
					count += 1 << (bits - ones)
				} else {
					count++
				}
				continue
			}
		}
		if strings.Contains(t, "-") {
			ips := utils.RangerToIP(t)
			count += len(ips)
			continue
		}
		count++
	}
	return count
}
