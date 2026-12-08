package web

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/TokEat/argus/scanner/ddout"
	"github.com/TokEat/argus/scanner/lib/ddfinger"
	"github.com/TokEat/argus/scanner/structs"
	"github.com/TokEat/argus/scanner/utils"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/httpx"
	"github.com/projectdiscovery/httpx/runner"
)

// DirBruteCallback 目录爆破回调。
func (rt *Runtime) DirBruteCallback(resp runner.Result) {
	if rt == nil {
		return
	}

	matched := make([]string, 0, 2)
	catchAll := rt.isHomepageCatchAll(resp)
	for _, path := range rt.matchingDirPaths(resp.Path) {
		for _, productName := range rt.DirDB[path] {
			success := !catchAll && rt.matchesProduct(resp, productName)

			if success {
				rootURL, _ := rt.upsertResponse(resp, false)
				rt.emit(ddout.OutputMessage{
					Type: "Active-Finger",
					Web: structs.WebInfo{
						Status: strconv.Itoa(resp.StatusCode),
						Title:  resp.Title,
					},
					Finger:        []string{productName},
					URI:           resp.URL,
					AdditionalMsg: "[directory-probe]",
				})
				if rootURL != "" {
					rt.addDirEvidence(rootURL+normalizedPath(resp), productName)
				}
				matched = append(matched, productName)
				continue
			}

			if catchAll || resp.StatusCode != 200 {
				continue
			}
			workflowEntity, ok := rt.WorkFlowDB[productName]
			if !ok || !workflowEntity.DirFallback {
				continue
			}

			rootURL, _ := rt.upsertResponse(resp, false)
			if rootURL == "" {
				continue
			}

			rt.emit(ddout.OutputMessage{
				Type: "Active-Finger",
				Web: structs.WebInfo{
					Status: strconv.Itoa(resp.StatusCode),
					Title:  resp.Title,
				},
				Finger:        []string{productName},
				URI:           resp.URL,
				AdditionalMsg: "[dir-fallback]",
			})
			matched = append(matched, productName)

			rt.addDirFallback(rootURL, productName)
		}
	}
	rt.emitDirProbe(resp, matched)
}

func (rt *Runtime) emitDirProbe(resp runner.Result, matched []string) {
	if rt == nil || !rt.ReportAllDirProbes || rt.emit == nil {
		return
	}
	body := resp.Body
	const maxBody = 2048
	if len(body) > maxBody {
		body = body[:maxBody]
	}
	rt.emit(structs.OutputMessage{
		Type: "Dir-Probe",
		Web: structs.WebInfo{
			Status: strconv.Itoa(resp.StatusCode),
			Title:  resp.Title,
			Size:   strconv.Itoa(resp.ContentLength),
		},
		URI:           resp.URL,
		Finger:        matched,
		AdditionalMsg: body,
	})
}

// HostBindCheck 域名绑定资产探测。
func (rt *Runtime) HostBindCheck(httpProxy string, webThreads int, webTimeout int) {
	if rt == nil {
		return
	}

	gologger.Info().Msg("域名绑定资产发现")

	var urls []string
	rt.lockURLMap()
	for rootURL := range rt.URLMap {
		URL, err := url.Parse(rootURL)
		if err != nil {
			continue
		}

		if strings.Contains(URL.Host, ":") {
			tmp := strings.Split(URL.Host, ":")
			if len(tmp) != 2 {
				continue
			}
			ip, port := tmp[0], tmp[1]
			if !utils.IsIPv4(ip) {
				continue
			}
			domains, ok := rt.IPDomainMap[ip]
			if !ok {
				continue
			}
			for _, domain := range domains {
				urls = append(urls, fmt.Sprintf("%v://%v:%v", URL.Scheme, domain, port))
			}
		} else {
			ip := URL.Host
			if !utils.IsIPv4(ip) {
				continue
			}
			domains, ok := rt.IPDomainMap[ip]
			if !ok {
				continue
			}
			for _, domain := range domains {
				urls = append(urls, fmt.Sprintf("%v://%v", URL.Scheme, domain))
			}
		}
	}
	rt.unlockURLMap()

	urls = utils.RemoveDuplicateElement(urls)
	gologger.Info().Msgf("[HostBind] 域名绑定探测目标数=%d (URLMap=%d, IPDomainMap=%d)", len(urls), len(rt.URLMap), len(rt.IPDomainMap))
	if len(urls) > 0 {
		httpx.DirBrute(urls, rt.HostBindCallback, httpProxy, webThreads, webTimeout)
	}
	gologger.AuditTimeLogger("域名绑定资产发现结束")
}

// HostBindCallback 域名绑定探测回调。
func (rt *Runtime) HostBindCallback(resp runner.Result) {
	if rt == nil || !rt.isNewHostBind(resp) {
		return
	}

	if rt.emit != nil {
		rt.emit(structs.OutputMessage{
			Type: "Domain-Bind",
			Web: structs.WebInfo{
				Status:       strconv.Itoa(resp.StatusCode),
				Title:        resp.Title,
				Cert:         compactCertificate(resp),
				Size:         strconv.Itoa(resp.ContentLength),
				Redirect:     webRedirect(resp),
				BodySHA256:   hashValue(resp, "body_sha256"),
				BodyMD5:      hashValue(resp, "body_md5"),
				BodySimhash:  hashValue(resp, "body_simhash"),
				HeaderSHA256: hashValue(resp, "header_sha256"),
				FavIconMMH3:  resp.FavIconMMH3,
				CertSHA256:   certificateSHA256(resp),
				Server:       resp.WebServer,
				ContentType:  resp.ContentType,
				BodyPreview:  normalizedBodyPreview(resp.Body),
			},
			URI:           resp.URL,
			AdditionalMsg: resp.Title,
			Tag:           rt.assetTag(resp.URL),
		})
	}

	rt.upsertResponse(resp, true)
}

// isHomepageCatchAll reports a directory probe that returned the same page as
// the already-recorded site root. Catch-all auth gates and SPA/history fallback
// pages share that signature and must not fan out into product fingerprints.
func (rt *Runtime) isHomepageCatchAll(resp runner.Result) bool {
	if rt == nil {
		return false
	}
	hash := hashValue(resp, "body_md5")
	if hash == "" {
		return false
	}
	parsed, err := url.Parse(responseURL(resp))
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return false
	}
	rootURL := fmt.Sprintf("%s://%s", parsed.Scheme, parsed.Host)
	path := normalizedPath(resp)
	if path == "/" {
		return false
	}

	rt.lockURLMap()
	defer rt.unlockURLMap()
	entry, ok := rt.URLMap[rootURL]
	if !ok || entry.WebPaths == nil {
		return false
	}
	home, ok := entry.WebPaths["/"]
	if !ok || home.Hash == "" || home.Hash != hash {
		return false
	}
	if home.StatusCode != 0 && home.StatusCode != resp.StatusCode {
		return false
	}
	return true
}

func (rt *Runtime) matchingDirPaths(respPath string) []string {
	var paths []string
	for dbPath := range rt.DirDB {
		if respPath == dbPath {
			paths = append(paths, dbPath)
		}
	}
	sort.Strings(paths)
	return paths
}

func (rt *Runtime) matchesProduct(resp runner.Result, productName string) bool {
	portInt, err := strconv.Atoi(resp.Port)
	if err != nil {
		portInt = -1
	}

	ctx := ddfinger.NewCheckContext(
		resp.Scheme,
		resp.Header,
		resp.Body,
		resp.WebServer,
		resp.Title,
		getTLSString(resp),
		portInt,
		normalizedPath(resp),
		hashValue(resp, "body_md5"),
		resp.FavIconMMH3,
		resp.StatusCode,
		resp.ContentType,
		"",
	)

	for _, finger := range rt.fingerprintByProduct[productName] {
		if ddfinger.DirProbeCheckWithContext(finger, ctx) {
			return true
		}
	}

	return false
}

func (rt *Runtime) isNewHostBind(resp runner.Result) bool {
	bodyHash := hashValue(resp, "body_md5")
	path := normalizedPath(resp)

	rt.lockURLMap()
	defer rt.unlockURLMap()

	for _, ip := range resp.A {
		for rootURL, urlEntry := range rt.URLMap {
			URL, err := url.Parse(rootURL)
			if err != nil {
				continue
			}
			if URL.Scheme != resp.Scheme {
				continue
			}
			if urlEntry.IP != ip {
				continue
			}
			if strconv.Itoa(urlEntry.Port) != resp.Port {
				continue
			}

			existingPath, ok := urlEntry.WebPaths[path]
			if !ok {
				continue
			}

			if existingPath.StatusCode != resp.StatusCode || existingPath.Hash != bodyHash {
				return true
			}
		}
	}

	return false
}

func (rt *Runtime) addDirFallback(rootURL string, productName string) {
	appendUniqueProduct(&rt.DirFallbackResultMap, rt.DirFallbackResultMapMu, rootURL, productName)
}

func (rt *Runtime) addDirEvidence(fullURL string, productName string) {
	appendUniqueProduct(&rt.DirEvidenceResultMap, rt.DirEvidenceResultMapMu, fullURL, productName)
}

func appendUniqueProduct(dst *map[string][]string, mu *sync.Mutex, key, productName string) {
	if dst == nil || key == "" || productName == "" {
		return
	}
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	if *dst == nil {
		*dst = make(map[string][]string)
	}
	existing := (*dst)[key]
	if utils.GetItemInArray(existing, productName) != -1 {
		return
	}
	(*dst)[key] = append(existing, productName)
}
