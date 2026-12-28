/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/ptr"

	sambav1 "github.com/cloudnative-ds/cnds/api/v1alpha1"
)

// Hibernation, shared by the Deployment-backed components (SambaRadius, SambaCertEnrollment, UpdateServer,
// SambaFederation gateway). Each carries spec.hibernation: when set, the operator scales its Deployment to
// zero — the pods go, the Deployment, Service and config stay, and clearing the flag brings it back. It is
// deliberately simple for Deployments (just a replica count), unlike the DC pods which are deleted while
// their PVCs are kept (SambaDomain.reconcileHibernated and the SambaFileServer bare pod).

// hibReplicas is the replica count given a hibernation flag: zero when hibernated, otherwise the desired count.
func hibReplicas(hibernated bool, want *int32) *int32 {
	if hibernated {
		return ptr.To[int32](0)
	}
	return want
}

// hibCondition is the Hibernated=True status condition a component sets while spec.hibernation holds.
func hibCondition(gen int64) metav1.Condition {
	return metav1.Condition{
		Type: sambav1.ConditionHibernated, Status: metav1.ConditionTrue, Reason: "Hibernated",
		Message:            "spec.hibernation is set: scaled to zero; pods removed, object and PVC kept",
		ObservedGeneration: gen,
	}
}

// setHibernated reflects spec.hibernation on the Hibernated status condition (True while set, False once
// cleared). Call it on every reconcile so the condition does not stay stale after un-hibernating.
func setHibernated(conds *[]metav1.Condition, hibernated bool, gen int64) {
	if hibernated {
		meta.SetStatusCondition(conds, hibCondition(gen))
		return
	}
	meta.SetStatusCondition(conds, metav1.Condition{
		Type: sambav1.ConditionHibernated, Status: metav1.ConditionFalse, Reason: "Running",
		Message: "spec.hibernation is not set; the component runs normally", ObservedGeneration: gen,
	})
}
