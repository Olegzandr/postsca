package values

import "fmt"

// A class observation is qualified by its interpretation. Actual membership
// of one value, for instance, cannot certify feasibility over other inputs.
type ClassObservation struct {
	Class, Interpretation, Status, Reason string
}

func MatchClass(class, interpretation string, obs ClassObservation) (bool, error) {
	if class == "" || class != obs.Class || interpretation == "" || interpretation != obs.Interpretation {
		return false, fmt.Errorf("Class ID or interpretation differs from the recorded observation")
	}
	switch obs.Status {
	case "TRUE":
		return true, nil
	case "FALSE":
		return false, nil
	default:
		if obs.Reason != "" {
			return false, fmt.Errorf("%s", obs.Reason)
		}
		return false, fmt.Errorf("No determinate observation for class %s", class)
	}
}
