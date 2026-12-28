package resources

import (
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestFSSharePVCAnnotations locks #4: a share's storage annotations land on its PVC (DC-PVC consistency, e.g.
// to select a provisioner pool), and no annotations means none are set.
func TestFSSharePVCAnnotations(t *testing.T) {
	fs := &sambav1.SambaFileServer{Name: "files", Namespace: "ad"}
	sh := sambav1.ShareSpec{Name: "docs", Storage: sambav1.StorageSpec{Annotations: map[string]string{"volume.example/pool": "ssd"}}}
	if got := FSSharePVC(fs, sh).Annotations["volume.example/pool"]; got != "ssd" {
		t.Fatalf("share PVC annotation not propagated: got %q", got)
	}
	bare := sambav1.ShareSpec{Name: "x"}
	if a := FSSharePVC(fs, bare).Annotations; a != nil {
		t.Fatalf("a share with no storage annotations must set none; got %v", a)
	}
}

// TestBackupPVCAnnotations locks #4 for the backup archive PVC.
func TestBackupPVCAnnotations(t *testing.T) {
	b := &sambav1.SambaDomainBackup{
		Name: "nightly", Namespace: "ad",
		Spec: sambav1.SambaDomainBackupSpec{Storage: sambav1.StorageSpec{Annotations: map[string]string{"volume.example/pool": "archive"}}},
	}
	if got := BackupPVC(b).Annotations["volume.example/pool"]; got != "archive" {
		t.Fatalf("backup PVC annotation not propagated: got %q", got)
	}
}
