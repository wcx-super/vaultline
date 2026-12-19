package main

import (
	"fmt"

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

func parentOf(r *engine.Repo, id string) *snapshot.Manifest {
	if id == "" {
		return nil
	}
	m, err := r.Snapshots.Load(id)
	if err != nil {
		return nil
	}
	return m
}

func snapsAt(all []*snapshot.Manifest, idx []int) []*snapshot.Manifest {
	out := make([]*snapshot.Manifest, len(idx))
	for i, j := range idx {
		out[i] = all[j]
	}
	return out
}
