package resources

import "testing"

func TestKitManifestsFile(t *testing.T) {
	cases := map[string]string{
		"corp.tar.bz2":                    "corp-manifests.yaml",
		"backups/corp-2026-11-16.tar.bz2": "backups/corp-2026-11-16-manifests.yaml",
		"corp-2026-11-16.tar.bz2":         "corp-2026-11-16-manifests.yaml",
		"a/b/c/dom.tar.bz2":               "a/b/c/dom-manifests.yaml",
	}
	for in, want := range cases {
		if got := KitManifestsFile(in); got != want {
			t.Errorf("KitManifestsFile(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFetchKitJob_S3(t *testing.T) {
	j := FetchKitJob("dr-corp", "ad", &S3RestoreInputs{
		Bucket: "mybk", Key: "p/corp.tar.bz2", Region: "eu-west-1", CredentialsSecret: "s3-creds",
	}, "", "", "p/corp-manifests.yaml")

	if j.Name != "dr-corp-fetchkit" {
		t.Fatalf("job name = %q, want dr-corp-fetchkit", j.Name)
	}
	spec := j.Spec.Template.Spec
	if spec.AutomountServiceAccountToken == nil || *spec.AutomountServiceAccountToken {
		t.Error("fetch-kit job must not automount a SA token (it needs no API access)")
	}
	if len(spec.Volumes) != 0 {
		t.Errorf("S3 fetch-kit wants no volumes, got %d", len(spec.Volumes))
	}
	if len(spec.Containers) != 1 {
		t.Fatalf("want 1 container, got %d", len(spec.Containers))
	}
	env := map[string]string{}
	for _, e := range spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if env["BUCKET"] != "mybk" || env["KEY"] != "p/corp-manifests.yaml" || env["REGION"] != "eu-west-1" {
		t.Errorf("S3 env wrong: %+v", env)
	}
	// Credentials must come from the referenced Secret, never be inlined.
	for _, e := range spec.Containers[0].Env {
		if e.Name == "AWS_SECRET_ACCESS_KEY" {
			if e.ValueFrom == nil || e.ValueFrom.SecretKeyRef == nil || e.ValueFrom.SecretKeyRef.Name != "s3-creds" {
				t.Error("AWS_SECRET_ACCESS_KEY must come from the credentials Secret")
			}
		}
	}
}

func TestFetchKitJob_PVC(t *testing.T) {
	j := FetchKitJob("dr-corp", "ad", nil, "my-archive", "", "corp-manifests.yaml")
	spec := j.Spec.Template.Spec
	if len(spec.Volumes) != 1 || spec.Volumes[0].PersistentVolumeClaim == nil ||
		spec.Volumes[0].PersistentVolumeClaim.ClaimName != "my-archive" {
		t.Fatalf("PVC fetch-kit must mount claim my-archive, got %+v", spec.Volumes)
	}
	env := map[string]string{}
	for _, e := range spec.Containers[0].Env {
		env[e.Name] = e.Value
	}
	if env["FILE"] != "corp-manifests.yaml" {
		t.Errorf("PVC env FILE = %q, want corp-manifests.yaml", env["FILE"])
	}
}
