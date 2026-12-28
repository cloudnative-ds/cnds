package resources

import (
	"slices"
	"strings"
	"testing"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

func hasArg(args []string, want string) bool {
	return slices.Contains(args, want)
}

func hasVol(names []string, want string) bool {
	return slices.Contains(names, want)
}

// TestUpdateServerOCIWiring verifies that an UpdateServer with storage.oci renders a Deployment that serves
// straight from the registry (--oci-repository + mounted dockerconfigjson), with no OBC and no PVCs.
func TestUpdateServerOCIWiring(t *testing.T) {
	us := &sambav1.UpdateServer{
		Name: "corp", Namespace: "samba-corp",
		Spec: sambav1.UpdateServerSpec{
			Storage: sambav1.UpdateStorageSpec{
				OCI: &sambav1.UpdateOCIStorageSpec{
					Repository:    "ghcr.io/example-org/updates/corp",
					AuthSecretRef: &sambav1.LocalRef{Name: "icr-pull"},
				},
			},
		},
	}
	dep := USDeployment(us, "op:img", "http://lb:8530")
	c := dep.Spec.Template.Spec.Containers[0]
	if !hasArg(c.Args, "--oci-repository=ghcr.io/example-org/updates/corp") {
		t.Errorf("missing --oci-repository in args: %v", c.Args)
	}
	if !hasArg(c.Args, "--oci-auth-file=/etc/oci-auth/.dockerconfigjson") {
		t.Errorf("missing --oci-auth-file in args: %v", c.Args)
	}
	if len(c.EnvFrom) != 0 {
		t.Errorf("OCI mode must not inject OBC env, got %v", c.EnvFrom)
	}
	volNames := make([]string, 0, len(dep.Spec.Template.Spec.Volumes))
	mountNames := make([]string, 0, len(c.VolumeMounts))
	for _, v := range dep.Spec.Template.Spec.Volumes {
		volNames = append(volNames, v.Name)
	}
	for _, m := range c.VolumeMounts {
		mountNames = append(mountNames, m.Name)
	}
	if !hasVol(volNames, "oci-auth") || !hasVol(mountNames, "oci-auth") {
		t.Errorf("missing oci-auth volume/mount: vols=%v mounts=%v", volNames, mountNames)
	}
	// no local-store flags
	for _, a := range c.Args {
		if strings.HasPrefix(a, "--store=") || strings.HasPrefix(a, "--content-dir=") {
			t.Errorf("OCI mode must not set local-store flags, found %q", a)
		}
	}
}

// TestUpdateMirrorOCIWiring verifies that an UpdateMirror with storage.oci renders a CronJob that mirrors into
// an (internet-zone) staging bucket and then pushes to the registry in the same pass (--export-oci + auth).
func TestUpdateMirrorOCIWiring(t *testing.T) {
	um := &sambav1.UpdateMirror{
		Name: "corp", Namespace: "samba-corp", Labels: map[string]string{UpdateChannelLabel: "corp"},
		Spec: sambav1.UpdateMirrorSpec{
			Storage: sambav1.UpdateStorageSpec{
				OCI: &sambav1.UpdateOCIStorageSpec{
					Repository:    "ghcr.io/example-org/updates/corp",
					AuthSecretRef: &sambav1.LocalRef{Name: "icr-pull"},
				},
			},
			Retention: &sambav1.UpdateRetentionSpec{KeepSupersededFor: "90d"},
		},
	}
	cj := UMCronJob(um, "mir:img")
	c := cj.Spec.JobTemplate.Spec.Template.Spec.Containers[0]
	if len(c.Args) == 0 || c.Args[0] != "run" {
		t.Errorf("expected 'run' subcommand first: %v", c.Args)
	}
	if !hasArg(c.Args, "--oci-repository=ghcr.io/example-org/updates/corp") {
		t.Errorf("missing --oci-repository: %v", c.Args)
	}
	if !hasArg(c.Args, "--keep-superseded-for=90d") {
		t.Errorf("missing --keep-superseded-for from retention spec: %v", c.Args)
	}
	if !hasArg(c.Args, "--update-channel=corp") {
		t.Errorf("missing --update-channel from the update-channel label: %v", c.Args)
	}
	if !hasArg(c.Args, "--oci-auth-file=/etc/oci-auth/.dockerconfigjson") {
		t.Errorf("missing --oci-auth-file: %v", c.Args)
	}
	// OCI writes straight to the registry: NO S3 bucket env injected (no transit).
	if len(c.EnvFrom) != 0 {
		t.Errorf("OCI mirror must not inject OBC env (no S3 transit), got %v", c.EnvFrom)
	}
}
