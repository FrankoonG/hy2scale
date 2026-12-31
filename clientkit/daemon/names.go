package daemon

import (
	"log"
	"os"
	"time"
)

// adoptNames gives every connected gateway the name its node reports and
// saves the configuration, as hy2scale does: the name an entry was added
// with only stands in until then.
func (k *Control) adoptNames() {
	if len(k.c.Engine().GatewayRenames()) == 0 || time.Now().Before(k.namesRetry) {
		return
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	names := k.c.Engine().GatewayRenames() // of the configuration held now
	if len(names) == 0 {
		return
	}
	if err := k.renameGateways(names); err != nil {
		k.namesRetry = time.Now().Add(time.Minute)
		log.Printf("[config] taking over the nodes' names: %v", err)
		return
	}
	for old, name := range names {
		log.Printf("[config] gateway %s is now %s, the name its node reports", old, name)
	}
}

// renameGateways applies and saves the renames. Called with k.mu held.
func (k *Control) renameGateways(names map[string]string) error {
	cfg, err := k.file.Config.RenameGateways(names)
	if err != nil {
		return err
	}
	next := *k.file
	next.Config = *cfg
	tmp, err := stageFile(k.path, &next)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	if err := k.c.ReloadAndCommit(&next.Config, func() error { return os.Rename(tmp, k.path) }); err != nil {
		return err
	}
	k.file = &next
	return nil
}
