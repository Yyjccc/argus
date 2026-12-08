package db

import (
	"log"

	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var assetBuffer = make(chan Asset, 10000)
var fpBuffer = make(chan FingerprintHit, 10000)
var vulnBuffer2 = make(chan Vulnerability, 10000)

var OnResultBatchSaved func(count int, rType string)

func StartBatchWriters() {
	go startGenericBatchWriter(assetBuffer, func(batch []Asset) {
		unique := make(map[string]Asset)
		var keys []string
		for _, a := range batch {
			k := a.ProjectID + "|" + a.Target + "|" + a.Protocol
			if _, exists := unique[k]; !exists {
				keys = append(keys, k)
			}
			unique[k] = a
		}
		var finalBatch []Asset
		for _, k := range keys {
			finalBatch = append(finalBatch, unique[k])
		}

		updates := append(
			clause.AssignmentColumns([]string{"task_id", "root_task_id", "port", "url", "title", "service", "cert_subject", "cert_expiry", "source", "tags", "cdn", "status", "updated_at"}),
			clause.Assignment{
				Column: clause.Column{Name: "source"},
				Value:  gorm.Expr("CASE WHEN EXCLUDED.source <> '' THEN EXCLUDED.source ELSE assets.source END"),
			},
		)
		if err := DB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "protocol"}},
			DoUpdates: updates,
		}).CreateInBatches(finalBatch, 500).Error; err != nil {
			log.Printf("[BatchWriter] failed to persist %d assets: %v", len(finalBatch), err)
			return
		}
		if OnResultBatchSaved != nil && len(finalBatch) > 0 {
			OnResultBatchSaved(len(finalBatch), "asset")
		}
	})
	go startGenericBatchWriter(fpBuffer, func(batch []FingerprintHit) {
		unique := make(map[string]FingerprintHit)
		var keys []string
		for _, f := range batch {
			k := f.ProjectID + "|" + f.Target + "|" + f.ProductName
			if _, exists := unique[k]; !exists {
				keys = append(keys, k)
			}
			unique[k] = f
		}
		var finalBatch []FingerprintHit
		for _, k := range keys {
			finalBatch = append(finalBatch, unique[k])
		}

		if err := DB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "product_name"}},
			DoUpdates: clause.AssignmentColumns([]string{"task_id", "root_task_id", "rule_name", "evidence", "updated_at"}),
		}).CreateInBatches(finalBatch, 500).Error; err != nil {
			log.Printf("[BatchWriter] failed to persist %d fingerprints: %v", len(finalBatch), err)
			return
		}
		if OnResultBatchSaved != nil && len(finalBatch) > 0 {
			OnResultBatchSaved(len(finalBatch), "fingerprint")
		}
	})
	go startGenericBatchWriter(vulnBuffer2, func(batch []Vulnerability) {
		unique := make(map[string]Vulnerability)
		var keys []string
		for _, v := range batch {
			k := v.ProjectID + "|" + v.Target + "|" + v.Plugin
			if _, exists := unique[k]; !exists {
				keys = append(keys, k)
			}
			unique[k] = v
		}
		var finalBatch []Vulnerability
		for _, k := range keys {
			finalBatch = append(finalBatch, unique[k])
		}

		if err := DB.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "project_id"}, {Name: "target"}, {Name: "plugin"}},
			DoUpdates: clause.AssignmentColumns([]string{"task_id", "root_task_id", "severity", "host", "port", "payload", "request", "response", "description", "reference", "matched_at", "updated_at"}),
		}).CreateInBatches(finalBatch, 500).Error; err != nil {
			log.Printf("[BatchWriter] failed to persist %d vulnerabilities: %v", len(finalBatch), err)
			return
		}
		if OnResultBatchSaved != nil && len(finalBatch) > 0 {
			OnResultBatchSaved(len(finalBatch), "vuln")
		}
	})
	startContentFindingsWriters()
}

func startGenericBatchWriter[T any](ch chan T, saveFunc func(batch []T)) {
	var batch []T
	ticker := time.NewTicker(200 * time.Millisecond)
	for {
		select {
		case v := <-ch:
			batch = append(batch, v)
			if len(batch) >= 500 {
				saveFunc(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				saveFunc(batch)
				batch = batch[:0]
			}
		}
	}
}
