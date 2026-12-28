//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// waitDirReady waits for the Ready condition of a directory resource.
func (s *Suite) waitDirReady(obj client.Object, conds func() []metav1.Condition, timeout time.Duration) {
	s.t.Helper()
	s.Eventually(fmt.Sprintf("%T %s Ready", obj, obj.GetName()), timeout, func() error {
		if err := env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: obj.GetName()}, obj); err != nil {
			return err
		}
		c := meta.FindStatusCondition(conds(), "Ready")
		if c == nil || c.Status != metav1.ConditionTrue {
			return fmt.Errorf("condition %+v", c)
		}
		return nil
	})
}

// ldapDNs lists the DNs matching a filter, read through LDAP from the toolbox (GSSAPI, read only).
func (s *Suite) ldapDNs(zone, base, filter string) []string {
	s.t.Helper()
	out := s.Toolbox("ldapsearch", "-LLL", "-Q", "-Y", "GSSAPI", "-H", "ldap://dc-0."+zone, "-b", base, filter, "dn")
	var dns []string
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "dn: "); ok {
			dns = append(dns, v)
		}
	}
	return dns
}

// TestJ2 covers milestone J2 — declarative directory objects (OUs, DNS records here; groups and users follow).
func TestJ2(t *testing.T) {
	s := NewSuite(t, "J2")
	const realm = "J2.CNDS.TEST"
	zone, base := strings.ToLower(realm), "DC=j2,DC=cnds,DC=test"
	s.must(env.Client.Create(s.ctx, s.Domain("corp", realm, "J2", func(d *sambav1.SambaDomain) {
		d.Spec.Management = sambav1.ManagementManaged
		d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete
	})))
	s.must(env.Client.Create(s.ctx, s.Domain("det", "DET.CNDS.TEST", "DET", func(d *sambav1.SambaDomain) { d.Spec.Storage.ReclaimPolicy = sambav1.ReclaimDelete })))
	s.WaitReady("corp", 5*time.Minute)
	d := s.Get("corp")
	s.StartToolbox(d.Status.DomainControllers[0].Address, realm)
	password := s.AdminPassword(d)
	s.must(s.Kinit("Administrator@"+realm, password))
	ref := sambav1.LocalRef{Name: "corp"}

	t.Run("ou-under-root", func(t *testing.T) {
		ou := &sambav1.SambaOrganizationalUnit{ObjectMeta: metav1.ObjectMeta{Name: "services", Namespace: s.NS},
			Spec: sambav1.SambaOrganizationalUnitSpec{DomainRef: ref, Name: "services"}}
		s.must(env.Client.Create(s.ctx, ou))
		s.waitDirReady(ou, func() []metav1.Condition { return ou.Status.Conditions }, 2*time.Minute)
		want := "OU=services,OU=cnds," + base
		if !strings.EqualFold(ou.Status.DN, want) || ou.Status.ObjectGUID == "" {
			t.Fatalf("status dn=%q guid=%q", ou.Status.DN, ou.Status.ObjectGUID)
		}
		if dns := s.ldapDNs(zone, base, "(ou=services)"); len(dns) != 1 || !strings.EqualFold(dns[0], want) {
			t.Fatalf("LDAP: %v", dns)
		}
	})

	t.Run("nested-ou", func(t *testing.T) {
		ou := &sambav1.SambaOrganizationalUnit{ObjectMeta: metav1.ObjectMeta{Name: "web", Namespace: s.NS},
			Spec: sambav1.SambaOrganizationalUnitSpec{DomainRef: ref, Name: "web", ParentRef: &sambav1.LocalRef{Name: "services"}}}
		s.must(env.Client.Create(s.ctx, ou))
		s.waitDirReady(ou, func() []metav1.Condition { return ou.Status.Conditions }, 2*time.Minute)
		if want := "OU=web,OU=services,OU=cnds," + base; !strings.EqualFold(ou.Status.DN, want) {
			t.Fatalf("dn=%q", ou.Status.DN)
		}
	})

	t.Run("dns-record-a", func(t *testing.T) {
		rec := &sambav1.SambaDNSRecord{ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: s.NS},
			Spec: sambav1.SambaDNSRecordSpec{DomainRef: ref, Name: "app", Type: "A", Data: []string{"192.0.2.50"}}}
		s.must(env.Client.Create(s.ctx, rec))
		s.waitDirReady(rec, func() []metav1.Condition { return rec.Status.Conditions }, 2*time.Minute)
		s.Eventually("app resolves", time.Minute, func() error {
			if out := strings.TrimSpace(s.Toolbox("dig", "+short", "app."+zone, "A")); out != "192.0.2.50" {
				return fmt.Errorf("dig = %q", out)
			}
			return nil
		})
		s.must(env.Client.Delete(s.ctx, rec))
		s.Eventually("app removed", time.Minute, func() error {
			if out := strings.TrimSpace(s.Toolbox("dig", "+short", "app."+zone, "A")); out != "" {
				return fmt.Errorf("dig = %q", out)
			}
			if s.Exists(&sambav1.SambaDNSRecord{}, "app") {
				return fmt.Errorf("resource still present")
			}
			return nil
		})
	})

	group := func(name string, members ...string) *sambav1.SambaGroup {
		g := &sambav1.SambaGroup{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.NS},
			Spec: sambav1.SambaGroupSpec{DomainRef: ref, Name: name, OURef: &sambav1.LocalRef{Name: "services"}}}
		for _, m := range members {
			g.Spec.Members = append(g.Spec.Members, sambav1.GroupMember{Kind: "SambaGroup", Name: m})
		}
		return g
	}
	members := func(dn string) []string {
		out := s.Toolbox("ldapsearch", "-LLL", "-Q", "-Y", "GSSAPI", "-H", "ldap://dc-0."+zone, "-b", dn, "-s", "base", "member")
		var ms []string
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, "member: "); ok {
				ms = append(ms, strings.ToLower(v))
			}
		}
		return ms
	}

	t.Run("group-membership", func(t *testing.T) {
		for _, g := range []*sambav1.SambaGroup{group("devs"), group("ops"), group("staff", "devs", "ops")} {
			s.must(env.Client.Create(s.ctx, g))
		}
		staff := &sambav1.SambaGroup{ObjectMeta: metav1.ObjectMeta{Name: "staff"}}
		s.waitDirReady(staff, func() []metav1.Condition { return staff.Status.Conditions }, 2*time.Minute)
		if want := "CN=staff,OU=services,OU=cnds," + base; !strings.EqualFold(staff.Status.DN, want) {
			t.Fatalf("dn=%q", staff.Status.DN)
		}
		devsDN := strings.ToLower("CN=devs,OU=services,OU=cnds," + base)
		opsDN := strings.ToLower("CN=ops,OU=services,OU=cnds," + base)
		if ms := members(staff.Status.DN); len(ms) != 2 || !slices.Contains(ms, devsDN) || !slices.Contains(ms, opsDN) {
			t.Fatalf("members = %v", ms)
		}
		// Removing a member from the resource removes it from AD.
		s.must(env.Client.Get(s.ctx, client.ObjectKeyFromObject(staff), staff))
		staff.Spec.Members = staff.Spec.Members[:1]
		s.must(env.Client.Update(s.ctx, staff))
		s.Eventually("member removed", time.Minute, func() error {
			if ms := members(staff.Status.DN); len(ms) != 1 || ms[0] != devsDN {
				return fmt.Errorf("members = %v", ms)
			}
			return nil
		})
	})

	t.Run("deletion-policy", func(t *testing.T) {
		// Directly under the root OU, which is never deleted: an orphaned group must not block other cleanups.
		del, orphan := group("gone"), group("kept")
		del.Spec.OURef, orphan.Spec.OURef = nil, nil
		orphan.Spec.DeletionPolicy = sambav1.DeletionOrphan
		for _, g := range []*sambav1.SambaGroup{del, orphan} {
			s.must(env.Client.Create(s.ctx, g))
			s.waitDirReady(g, func() []metav1.Condition { return g.Status.Conditions }, 2*time.Minute)
			s.must(env.Client.Delete(s.ctx, g))
		}
		s.Eventually("resources deleted", time.Minute, func() error {
			if s.Exists(&sambav1.SambaGroup{}, "gone") || s.Exists(&sambav1.SambaGroup{}, "kept") {
				return fmt.Errorf("still present")
			}
			return nil
		})
		if dns := s.ldapDNs(zone, base, "(cn=gone)"); len(dns) != 0 {
			t.Errorf("Delete must remove the AD group: %v", dns)
		}
		if dns := s.ldapDNs(zone, base, "(cn=kept)"); len(dns) != 1 {
			t.Errorf("Orphan must keep the AD group: %v", dns)
		}
	})

	// ldbmodify in the DC pod plays the part of an administrator editing the directory by hand.
	byHand := func(ldif string) {
		s.t.Helper()
		if out, err := s.DCExec("corp-dc-0", strings.NewReader(ldif), "ldbmodify", "-H", "/var/lib/samba/private/sam.ldb"); err != nil {
			s.t.Fatalf("manual change: %v %s", err, out)
		}
	}
	attr := func(dn, name string) string {
		out := s.Toolbox("ldapsearch", "-LLL", "-Q", "-Y", "GSSAPI", "-H", "ldap://dc-0."+zone, "-b", dn, "-s", "base", name)
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, name+": "); ok {
				return v
			}
		}
		return ""
	}

	t.Run("drift-managed-attribute-reverts", func(t *testing.T) {
		desc := "Applications"
		ou := &sambav1.SambaOrganizationalUnit{ObjectMeta: metav1.ObjectMeta{Name: "apps", Namespace: s.NS},
			Spec: sambav1.SambaOrganizationalUnitSpec{DomainRef: ref, Name: "apps", Description: &desc}}
		s.must(env.Client.Create(s.ctx, ou))
		s.waitDirReady(ou, func() []metav1.Condition { return ou.Status.Conditions }, 2*time.Minute)
		byHand("dn: " + ou.Status.DN + "\nchangetype: modify\nreplace: description\ndescription: edited by hand\n-\nreplace: l\nl: Paris\n")
		s.Eventually("managed description restored", time.Minute, func() error {
			if v := attr(ou.Status.DN, "description"); v != desc {
				return fmt.Errorf("description = %q", v)
			}
			return nil
		})
		if v := attr(ou.Status.DN, "l"); v != "Paris" {
			t.Fatalf("an attribute the resource does not declare must stay as edited, l = %q", v)
		}
	})

	t.Run("manual-object-untouched", func(t *testing.T) {
		root := "OU=cnds," + base
		byHand("dn: CN=handmade," + root + "\nchangetype: add\nobjectClass: group\nsAMAccountName: handmade\ndescription: made by hand\n")
		before := attr("CN=handmade,"+root, "uSNChanged")
		// A resource with the same name must not take it over without the adoption annotation.
		g := &sambav1.SambaGroup{ObjectMeta: metav1.ObjectMeta{Name: "handmade", Namespace: s.NS},
			Spec: sambav1.SambaGroupSpec{DomainRef: ref, Name: "handmade", Description: ptrTo("managed")}}
		s.must(env.Client.Create(s.ctx, g))
		s.Eventually("AlreadyExists", time.Minute, func() error {
			if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(g), g); err != nil {
				return err
			}
			if c := meta.FindStatusCondition(g.Status.Conditions, "Ready"); c == nil || c.Reason != sambav1.ReasonAlreadyExists {
				return fmt.Errorf("condition %+v", c)
			}
			return nil
		})
		s.must(env.Client.Delete(s.ctx, g))
		s.Eventually("resource deleted", time.Minute, func() error {
			if s.Exists(&sambav1.SambaGroup{}, "handmade") {
				return fmt.Errorf("still present")
			}
			return nil
		})
		if after := attr("CN=handmade,"+root, "uSNChanged"); after == "" || after != before {
			t.Fatalf("hand-made group modified or deleted: uSNChanged %q -> %q", before, after)
		}
		if v := attr("CN=handmade,"+root, "description"); v != "made by hand" {
			t.Fatalf("description = %q", v)
		}
	})

	t.Run("adoption-with-annotation", func(t *testing.T) {
		root := "OU=cnds," + base
		byHand("dn: CN=legacy," + root + "\nchangetype: add\nobjectClass: group\nsAMAccountName: legacy\n")
		// LDAP returns objectGUID in binary form; ldbsearch prints it as text, like the status.
		out, err := s.DCExec("corp-dc-0", nil, "ldbsearch", "-H", "/var/lib/samba/private/sam.ldb", "-s", "base", "-b", "CN=legacy,"+root, "objectGUID")
		s.must(err)
		guid := ""
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, "objectGUID: "); ok {
				guid = v
			}
		}
		g := &sambav1.SambaGroup{ObjectMeta: metav1.ObjectMeta{Name: "legacy", Namespace: s.NS,
			Annotations: map[string]string{sambav1.AnnotationAdopt: "true"}},
			Spec: sambav1.SambaGroupSpec{DomainRef: ref, Name: "legacy", Description: ptrTo("adopted")}}
		s.must(env.Client.Create(s.ctx, g))
		s.waitDirReady(g, func() []metav1.Condition { return g.Status.Conditions }, 2*time.Minute)
		if g.Status.ObjectGUID != guid || attr("CN=legacy,"+root, "description") != "adopted" {
			t.Fatalf("adoption: guid %q (AD %q)", g.Status.ObjectGUID, guid)
		}
	})

	// makeSecret stores a value in a Secret of the suite namespace.
	makeSecret := func(name, value string) {
		s.t.Helper()
		sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.NS},
			Data: map[string][]byte{"password": []byte(value)}}
		s.must(env.Client.Create(s.ctx, sec))
	}
	userSpec := func(name string, mut ...func(*sambav1.SambaUser)) *sambav1.SambaUser {
		u := &sambav1.SambaUser{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: s.NS},
			Spec: sambav1.SambaUserSpec{DomainRef: ref, SAMAccountName: name, OURef: &sambav1.LocalRef{Name: "services"},
				PasswordSecretRef: sambav1.SecretKeyRef{Name: name + "-pw"}}}
		for _, m := range mut {
			m(u)
		}
		return u
	}

	t.Run("user-created-in-ou", func(t *testing.T) {
		makeSecret("alice-pw", "Alice-"+randHex(8)+"-aA1")
		u := userSpec("alice")
		s.must(env.Client.Create(s.ctx, u))
		s.waitDirReady(u, func() []metav1.Condition { return u.Status.Conditions }, 2*time.Minute)
		if want := "CN=alice,OU=services,OU=cnds," + base; !strings.EqualFold(u.Status.DN, want) {
			t.Fatalf("dn=%q", u.Status.DN)
		}
		if u.Status.PasswordHash == "" || strings.Contains(u.Status.PasswordHash, "Alice") {
			t.Fatalf("passwordHash = %q", u.Status.PasswordHash)
		}
		// Account present and enabled (userAccountControl bit NORMAL_ACCOUNT, not ACCOUNTDISABLE).
		uac := attr(u.Status.DN, "userAccountControl")
		if uac != "512" {
			t.Fatalf("userAccountControl = %q, want 512 (enabled normal account)", uac)
		}
	})

	t.Run("user-credential-and-rotation", func(t *testing.T) {
		pw1 := "Bob-" + randHex(8) + "-aA1"
		makeSecret("bob-pw", pw1)
		u := userSpec("bob")
		s.must(env.Client.Create(s.ctx, u))
		s.waitDirReady(u, func() []metav1.Condition { return u.Status.Conditions }, 2*time.Minute)
		if err := s.Kinit("bob@"+realm, pw1); err != nil {
			t.Fatalf("ticket with the Secret value: %v", err)
		}
		// Rotate: change the Secret, the reconciler applies it.
		sec := &corev1.Secret{}
		s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "bob-pw"}, sec))
		pw2 := "Bob2-" + randHex(8) + "-aA1"
		sec.Data["password"] = []byte(pw2)
		s.must(env.Client.Update(s.ctx, sec))
		s.Eventually("new value accepted", 90*time.Second, func() error { return s.Kinit("bob@"+realm, pw2) })
		if err := s.Kinit("bob@"+realm, pw1); err == nil {
			t.Fatal("the old value must no longer obtain a ticket")
		}
		// A steady Secret must not rewrite pwdLastSet on every loop.
		set1 := attr(u.Status.DN, "pwdLastSet")
		s.must(env.Client.Get(s.ctx, client.ObjectKeyFromObject(u), u))
		syncs1 := s.agentDirectorySyncs("corp-dc-0")
		s.Eventually("ten reconcile loops", 90*time.Second, func() error {
			if s.agentDirectorySyncs("corp-dc-0") < syncs1+10 {
				return fmt.Errorf("waiting for loops")
			}
			return nil
		})
		if set2 := attr(u.Status.DN, "pwdLastSet"); set2 != set1 {
			t.Fatalf("pwdLastSet changed without a Secret change: %q -> %q", set1, set2)
		}
		s.must(s.Kinit("Administrator@"+realm, password)) // restore admin ticket for later reads
	})

	t.Run("service-principal-name", func(t *testing.T) {
		makeSecret("svc-sql-pw", "Svc-"+randHex(8)+"-aA1")
		spn := "HTTP/app." + zone
		u := userSpec("svc-sql", func(u *sambav1.SambaUser) { u.Spec.ServicePrincipalNames = []string{spn} })
		s.must(env.Client.Create(s.ctx, u))
		s.waitDirReady(u, func() []metav1.Condition { return u.Status.Conditions }, 2*time.Minute)
		if out, err := s.TryToolbox("kvno", spn); err != nil || !strings.Contains(out, "kvno = ") {
			t.Fatalf("service ticket for %s: %v\n%s", spn, err, out)
		}
	})

	t.Run("user-as-group-member", func(t *testing.T) {
		makeSecret("dave-pw", "Dave-"+randHex(8)+"-aA1")
		s.must(env.Client.Create(s.ctx, userSpec("dave")))
		g := group("team")
		g.Spec.Members = []sambav1.GroupMember{{Kind: "SambaUser", Name: "dave"}}
		s.must(env.Client.Create(s.ctx, g))
		s.waitDirReady(g, func() []metav1.Condition { return g.Status.Conditions }, 2*time.Minute)
		daveDN := strings.ToLower("CN=dave,OU=services,OU=cnds," + base)
		if ms := members(g.Status.DN); len(ms) != 1 || ms[0] != daveDN {
			t.Fatalf("members = %v", ms)
		}
	})

	t.Run("user-deletion-policy", func(t *testing.T) {
		makeSecret("gone-pw", "Gone-"+randHex(8)+"-aA1")
		makeSecret("kept-pw", "Kept-"+randHex(8)+"-aA1")
		del := userSpec("ugone", func(u *sambav1.SambaUser) { u.Spec.OURef = nil })
		orphan := userSpec("ukept", func(u *sambav1.SambaUser) { u.Spec.OURef = nil; u.Spec.DeletionPolicy = sambav1.DeletionOrphan })
		del.Spec.PasswordSecretRef.Name, orphan.Spec.PasswordSecretRef.Name = "gone-pw", "kept-pw"
		for _, u := range []*sambav1.SambaUser{del, orphan} {
			s.must(env.Client.Create(s.ctx, u))
			s.waitDirReady(u, func() []metav1.Condition { return u.Status.Conditions }, 2*time.Minute)
			s.must(env.Client.Delete(s.ctx, u))
		}
		s.Eventually("resources deleted", time.Minute, func() error {
			if s.Exists(&sambav1.SambaUser{}, "ugone") || s.Exists(&sambav1.SambaUser{}, "ukept") {
				return fmt.Errorf("still present")
			}
			return nil
		})
		if dns := s.ldapDNs(zone, base, "(sAMAccountName=ugone)"); len(dns) != 0 {
			t.Errorf("Delete must remove the account: %v", dns)
		}
		if dns := s.ldapDNs(zone, base, "(sAMAccountName=ukept)"); len(dns) != 1 {
			t.Errorf("Orphan must keep the account: %v", dns)
		}
	})

	t.Run("secret-value-not-logged", func(t *testing.T) {
		value := "Nolog-" + randHex(10) + "-aA1"
		makeSecret("erin-pw", value)
		u := userSpec("erin")
		s.must(env.Client.Create(s.ctx, u))
		s.waitDirReady(u, func() []metav1.Condition { return u.Status.Conditions }, 2*time.Minute)
		sources := map[string]string{
			"operator log": s.operatorLog(),
			"agent log":    s.podLog(s.NS, "corp-dc-0", "samba"),
			"events":       s.events(),
			"user status":  fmt.Sprintf("%+v", s.Get("corp")) + mustJSON(u.Status),
		}
		for where, text := range sources {
			if strings.Contains(text, value) {
				t.Errorf("Secret value leaked into %s", where)
			}
		}
	})

	t.Run("non-empty-ou-not-deleted", func(t *testing.T) {
		ou := &sambav1.SambaOrganizationalUnit{ObjectMeta: metav1.ObjectMeta{Name: "web"}}
		s.must(env.Client.Get(s.ctx, types.NamespacedName{Namespace: s.NS, Name: "services"}, ou))
		s.must(env.Client.Delete(s.ctx, ou)) // still holds OU=web and the groups
		s.Eventually("DeletionBlocked", time.Minute, func() error {
			if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(ou), ou); err != nil {
				return err
			}
			if c := meta.FindStatusCondition(ou.Status.Conditions, "Ready"); c == nil || c.Reason != "DeletionBlocked" {
				return fmt.Errorf("condition %+v", c)
			}
			return nil
		})
		if dns := s.ldapDNs(zone, base, "(ou=services)"); len(dns) != 1 {
			t.Fatalf("a non-empty OU must stay in AD: %v", dns)
		}
	})

	t.Run("detached-domain-not-applied", func(t *testing.T) {
		ou := &sambav1.SambaOrganizationalUnit{ObjectMeta: metav1.ObjectMeta{Name: "det-ou", Namespace: s.NS},
			Spec: sambav1.SambaOrganizationalUnitSpec{DomainRef: sambav1.LocalRef{Name: "det"}, Name: "det-ou"}}
		s.must(env.Client.Create(s.ctx, ou))
		s.Eventually("DomainDetached", 2*time.Minute, func() error {
			if err := env.Client.Get(s.ctx, client.ObjectKeyFromObject(ou), ou); err != nil {
				return err
			}
			if c := meta.FindStatusCondition(ou.Status.Conditions, "Ready"); c == nil || c.Reason != sambav1.ReasonDomainDetached {
				return fmt.Errorf("condition %+v", c)
			}
			return nil
		})
		s.must(env.Client.Delete(s.ctx, ou))
		s.Eventually("released", time.Minute, func() error {
			if s.Exists(&sambav1.SambaOrganizationalUnit{}, "det-ou") {
				return fmt.Errorf("still present")
			}
			return nil
		})
	})
}

func ptrTo[T any](v T) *T { return &v }

// agentDirectorySyncs reads the directory reconcile-loop counter from the agent status endpoint of a DC pod.
func (s *Suite) agentDirectorySyncs(pod string) int {
	s.t.Helper()
	const prog = "import json,urllib.request;print(json.load(urllib.request.urlopen('http://127.0.0.1:9100/status')).get('directorySyncs',0))"
	out, err := s.DCExec(pod, nil, "python3", "-c", prog)
	if err != nil {
		s.t.Fatalf("agent status: %v\n%s", err, out)
	}
	n := 0
	fmt.Sscanf(strings.TrimSpace(out), "%d", &n)
	return n
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
