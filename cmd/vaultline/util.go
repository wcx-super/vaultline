package main

import (
	"fmt"

	"vaultline/internal/detect"
	"vaultline/internal/engine"
	"vaultline/internal/snapshot"
)

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}

// latestReport runs detect.Scan over every snapshot of m's source and
// returns the report for m (the newest one).
func latestReport(r *engine.Repo, m *snapshot.Manifest) (detect.Report, error) {
	all, err := r.Snapshots.List()
	if err != nil {
		return detect.Report{}, err
	}
	var chain []*snapshot.Manifest
	for _, s := range all {
		if s.Source == m.Source {
			chain = append(chain, s)
		}
	}
	reports, _ := detect.Scan(chain, detect.DefaultConfig)
	for _, rep := range reports {
		if rep.Snapshot == m.ID {
			return rep, nil
		}
	}
	return detect.Report{}, fmt.Errorf("snapshot %s not found after backup", m.ID)
}

func snapsAt(all []*snapshot.Manifest, idx []int) []*snapshot.Manifest {
	out := make([]*snapshot.Manifest, len(idx))
	for i, j := range idx {
		out[i] = all[j]
	}
	return out
}
