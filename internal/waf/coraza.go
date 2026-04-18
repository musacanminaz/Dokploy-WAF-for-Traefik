package waf

import (
	"fmt"
	"strings"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/types"

	"github.com/dokploy/waf/internal/config"
)

// Engine wraps a Coraza WAF with OWASP CRS preloaded.
type Engine struct {
	waf coraza.WAF
}

type Verdict struct {
	Interrupted bool
	RuleID      int
	Action      string
	Status      int
	Log         string
}

func New(cfg config.CorazaConfig) (*Engine, error) {
	var directives strings.Builder

	if cfg.IncludeCRS {
		directives.WriteString("Include @coraza.conf-recommended\n")
		directives.WriteString("Include @crs-setup.conf.example\n")
		fmt.Fprintf(&directives, "SecAction \"id:900000,phase:1,nolog,pass,t:none,setvar:tx.blocking_paranoia_level=%d\"\n", cfg.ParanoiaLevel)
		fmt.Fprintf(&directives, "SecAction \"id:900110,phase:1,nolog,pass,t:none,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d\"\n", cfg.AnomalyInbound, cfg.AnomalyOutbound)
		directives.WriteString("Include @owasp_crs/*.conf\n")
	}
	for _, rule := range cfg.ExtraRules {
		directives.WriteString(rule)
		directives.WriteString("\n")
	}

	wafCfg := coraza.NewWAFConfig().
		WithRootFS(coreruleset.FS).
		WithDirectives(directives.String())

	w, err := coraza.NewWAF(wafCfg)
	if err != nil {
		return nil, fmt.Errorf("coraza init: %w", err)
	}
	return &Engine{waf: w}, nil
}

// NewTransaction creates a transaction for a request. It must be Close()d.
func (e *Engine) NewTransaction() types.Transaction {
	return e.waf.NewTransaction()
}

// NewTransactionWithID allows correlating logs with a request ID.
func (e *Engine) NewTransactionWithID(id string) types.Transaction {
	return e.waf.NewTransactionWithID(id)
}

// VerdictFrom converts a Coraza Interruption to our Verdict type.
func VerdictFrom(it *types.Interruption) Verdict {
	if it == nil {
		return Verdict{}
	}
	status := it.Status
	if status == 0 {
		status = 403
	}
	return Verdict{
		Interrupted: true,
		RuleID:      it.RuleID,
		Action:      it.Action,
		Status:      status,
		Log:         fmt.Sprintf("coraza rule %d triggered action=%s", it.RuleID, it.Action),
	}
}
