package reasoncodes

import "testing"

func TestRegistryStrings(t *testing.T) {
	if len(All()) != 128 {
		t.Fatalf("All() = %d codes, want the registry's 128", len(All()))
	}
	if !IsRegistered(InformationFlowDenied) || InformationFlowDenied != "INFORMATION_FLOW_DENIED" {
		t.Fatal("INFORMATION_FLOW_DENIED must be registered under its wire string")
	}
	if !IsRegistered(EmergencyStopFenced) || EmergencyStopFenced != "EMERGENCY_STOP_FENCED" {
		t.Fatal("EMERGENCY_STOP_FENCED must be registered under its wire string")
	}
	if IsRegistered("NOT_A_REGISTERED_CODE") {
		t.Fatal("an unknown code must classify as unregistered, not match")
	}
}
