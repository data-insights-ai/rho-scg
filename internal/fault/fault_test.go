package fault

import (
	"strings"
	"testing"
)

func TestOperationalError_Message(t *testing.T) {
	err := Operationalf("platform returned %d", 503)
	if !strings.Contains(err.Error(), "503") {
		t.Errorf("Error() = %q, want it to carry the detail", err.Error())
	}
}
