package syncing

// SyncProgress is a snapshot of work measured so far in a running sync.
type SyncProgress struct {
	Stage, Endpoint                string
	VaultsChecked, ItemsChecked    int
	ChangesPlanned, ChangesApplied int
	PlanReady                      bool
}
