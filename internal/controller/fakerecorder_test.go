package controller

import (
	"fmt"

	"k8s.io/apimachinery/pkg/runtime"
)

// fakeEventRecorder implements recorder.EventRecorder (the events.k8s.io/v1 API) for tests,
// exposing an Events channel like the old record.FakeRecorder did.
type fakeEventRecorder struct{ Events chan string }

func newFakeEventRecorder(n int) *fakeEventRecorder {
	return &fakeEventRecorder{Events: make(chan string, n)}
}

func (f *fakeEventRecorder) Eventf(_, _ runtime.Object, eventtype, reason, _, note string, args ...any) {
	f.Events <- fmt.Sprintf(eventtype+" "+reason+" "+note, args...)
}

func (f *fakeEventRecorder) AnnotatedEventf(_, _ runtime.Object, _ map[string]string, eventtype, reason, _, note string, args ...any) {
	f.Events <- fmt.Sprintf(eventtype+" "+reason+" "+note, args...)
}
