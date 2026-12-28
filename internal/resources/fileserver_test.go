package resources

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/util/validation"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// TestFSPodShareVolumeNameValid locks Q-06: a share name with spaces, uppercase or dots (legitimate in SMB)
// must still yield a valid DNS-1123 volume/mount name, consistent with the share PVC, while the mount path
// keeps the real share name.
func TestFSPodShareVolumeNameValid(t *testing.T) {
	const raw = "Projets RH.2024"
	fs := fileServer(func(f *sambav1.SambaFileServer) {
		f.Spec.Shares = []sambav1.ShareSpec{{Name: raw}}
	})
	pod := FSPod(fs, FSPodInputs{Image: "fs@sha256:1", AgentImage: "op@sha256:2", Realm: "CORP.EXAMPLE.ORG"})

	var volName string
	for _, v := range pod.Spec.Volumes {
		if !strings.HasPrefix(v.Name, "share-") {
			continue
		}
		volName = v.Name
		if errs := validation.IsDNS1123Label(v.Name); len(errs) > 0 {
			t.Errorf("share volume name %q is not a valid DNS-1123 label: %v", v.Name, errs)
		}
		if v.PersistentVolumeClaim == nil || v.PersistentVolumeClaim.ClaimName != FSSharePVCName(fs, raw) {
			t.Errorf("volume %q claim does not match the share PVC name %q", v.Name, FSSharePVCName(fs, raw))
		}
	}
	if volName == "" {
		t.Fatal("no share volume was built")
	}
	found := false
	for _, m := range pod.Spec.Containers[0].VolumeMounts {
		if m.Name == volName {
			found = true
			if !strings.HasSuffix(m.MountPath, "/"+raw) {
				t.Errorf("mount path lost the real share name: %q", m.MountPath)
			}
		}
	}
	if !found {
		t.Errorf("no VolumeMount matched the share volume name %q", volName)
	}
}

func fileServer(mut ...func(*sambav1.SambaFileServer)) *sambav1.SambaFileServer {
	fs := &sambav1.SambaFileServer{
		Name: "files", Namespace: "ad",
		Spec: sambav1.SambaFileServerSpec{
			DomainRef: &sambav1.LocalRef{Name: "corp"},
			Shares: []sambav1.ShareSpec{{Name: "projets",
				ReadWriteGroups: []sambav1.GroupRef{{Name: "engineers"}},
				ReadOnlyGroups:  []sambav1.GroupRef{{Name: "interns"}}}},
		},
	}
	for _, m := range mut {
		m(fs)
	}
	return fs
}

func TestFSPodUnprivilegedMemberRole(t *testing.T) {
	fs := fileServer()
	pod := FSPod(fs, FSPodInputs{Image: "fs@sha256:1", AgentImage: "op@sha256:2", RestartConf: "x",
		Nameservers: []string{"10.0.0.1"}, Realm: "CORP.EXAMPLE.ORG", Bootstrap: true, JoinSecret: "corp-admin", JoinPassKey: "password"})
	c := pod.Spec.Containers[0]
	if c.SecurityContext.Privileged != nil || slices.Contains(c.SecurityContext.Capabilities.Add, "SYS_ADMIN") {
		t.Fatal("file server must be unprivileged")
	}
	var role, bootstrap string
	for _, e := range c.Env {
		if e.Name == "CNDS_ROLE" {
			role = e.Value
		}
		if e.Name == "CNDS_BOOTSTRAP" {
			bootstrap = e.Value
		}
	}
	if role != "fileserver" || bootstrap != "provision" {
		t.Fatalf("role=%q bootstrap=%q", role, bootstrap)
	}
	if c.Command[0] != AgentBinary {
		t.Fatalf("command=%v", c.Command)
	}
	hasJoin := false
	for _, v := range pod.Spec.Volumes {
		if v.Name == "join" && v.Secret != nil && v.Secret.SecretName == "corp-admin" {
			hasJoin = true
		}
	}
	if !hasJoin {
		t.Fatal("bootstrap pod must mount the join secret")
	}
	// A non-bootstrap pod has no join secret.
	np := FSPod(fs, FSPodInputs{Image: "fs@sha256:1", AgentImage: "op@sha256:2", Realm: "CORP.EXAMPLE.ORG"})
	for _, v := range np.Spec.Volumes {
		if v.Name == "join" {
			t.Fatal("non-bootstrap pod must not mount the join secret")
		}
	}
}

func TestFSSharesJSON(t *testing.T) {
	j := FSSharesJSON(fileServer())
	for _, want := range []string{`"name":"projets"`, `"path":"/srv/projets"`, `"readWriteGroups":["engineers"]`, `"readOnlyGroups":["interns"]`} {
		if !strings.Contains(j, want) {
			t.Errorf("missing %q in %s", want, j)
		}
	}
}

// TestFSPodSpecHashIgnoresShareACL locks the hot-reload split: a share ACL change must leave the pod
// spec-hash untouched (no restart, the agent reloads it), while adding a share or changing the global
// config must change it (a restart is required).
func TestFSPodSpecHashIgnoresShareACL(t *testing.T) {
	hash := func(mut func(*sambav1.SambaFileServer), restartConf string) string {
		fs := fileServer()
		if mut != nil {
			fs = fileServer(mut)
		}
		return FSPod(fs, FSPodInputs{Image: "fs@sha256:1", AgentImage: "op@sha256:2", RestartConf: restartConf, Realm: "CORP.EXAMPLE.ORG"}).
			Annotations[AnnotationSpecHash]
	}
	base := hash(nil, "GLOBAL")
	if acl := hash(func(fs *sambav1.SambaFileServer) {
		fs.Spec.Shares[0].ReadWriteGroups = []sambav1.GroupRef{{Name: "auditors"}}
	}, "GLOBAL"); acl != base {
		t.Error("a share ACL change must not change the spec-hash (would force a needless restart)")
	}
	if add := hash(func(fs *sambav1.SambaFileServer) {
		fs.Spec.Shares = append(fs.Spec.Shares, sambav1.ShareSpec{Name: "docs"})
	}, "GLOBAL"); add == base {
		t.Error("adding a share must change the spec-hash (new volume needs a restart)")
	}
	if global := hash(nil, "GLOBAL2"); global == base {
		t.Error("a global config change must change the spec-hash")
	}
}

func TestFSServiceSelectorAndPort(t *testing.T) {
	svc := FSService(fileServer())
	if svc.Spec.Selector["cnds.dev/fileserver"] != "files" || svc.Spec.Ports[0].Port != 445 {
		t.Fatalf("service %+v", svc.Spec)
	}
}
