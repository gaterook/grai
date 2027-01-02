package cli

import (
	"fmt"
	"time"

	"github.com/gaterook/grai/internal/autoupdate"
	"github.com/gaterook/grai/internal/clients"
	"github.com/gaterook/grai/internal/daemon"
	"github.com/gaterook/grai/internal/ops"
	"github.com/gaterook/grai/internal/packages"
	"github.com/gaterook/grai/internal/updater"
	"github.com/gaterook/grai/internal/version"
	"github.com/gaterook/grai/internal/web"
)

// Read from the CLI's home. In particular an older daemon cannot tell
// which client extensions the person still needs to refresh.
type installationInfo struct {
	Installation      updater.InstallStatus `json:"installation"`
	OlderClientCopies []clients.ClientCopy  `json:"olderClientCopies,omitempty"`
	KeptJavaRuntimes  []string              `json:"keptJavaRuntimes,omitempty"`
	// LastAutomaticUpdate is for a GRAI that does not run, above all one that an
	// automatic update left like that.
	LastAutomaticUpdate string `json:"lastAutomaticUpdate,omitempty"`
}

func inspectCLI(home string) installationInfo {
	ins := updater.InspectInstallation(home)
	v := version.Version
	if ins.InPlace {
		v = ins.Record.Version
	}
	info := installationInfo{Installation: ins, OlderClientCopies: clients.OlderClientCopies(v), KeptJavaRuntimes: packages.KeptJavaRuntimes(home)}
	if st, err := autoupdate.Load(home); err == nil {
		info.LastAutomaticUpdate = st.Text(v, false, time.Now())
	}
	return info
}

func (i installationInfo) checks() []ops.DoctorCheck {
	var checks []ops.DoctorCheck
	if i.Installation.Problem != "" {
		checks = append(checks, ops.DoctorCheck{Name: "installation", Detail: i.Installation.Problem, Fix: "Run grai clients refresh with the installed CLI."})
	} else if r := i.Installation.Record; r != nil {
		detail := fmt.Sprintf("GRAI v%s at %s", r.Version, r.Path)
		if updater.CompareSemver(version.Version, r.Version) < 0 {
			detail += ". This CLI is older (v" + version.Version + ")."
		}
		checks = append(checks, ops.DoctorCheck{Name: "installation", OK: true, Detail: detail})
	}
	for _, copy := range i.OlderClientCopies {
		fix := "Run grai clients refresh."
		if copy.Client == "claude-desktop" {
			fix = "Update the GRAI extension in Claude Desktop."
			if i.Installation.InPlace {
				newer := updater.CompareSemver(copy.Version, i.Installation.Record.Version) > 0
				switch {
				case newer && (!copy.StartsInstalled() || updater.CompareSemver(copy.Version, "0.7.8") < 0):
					fix = "It is newer than the installed GRAI. Run grai update --apply."
				case copy.StartsInstalled():
					fix = "It starts the installed GRAI, so you can leave it as it is."
				}
			}
		}
		checks = append(checks, ops.DoctorCheck{Name: "client_copy", OK: true, Detail: fmt.Sprintf("%s keeps GRAI v%s at %s. %s", copy.Client, copy.Version, copy.Path, fix)})
	}
	for _, path := range i.KeptJavaRuntimes {
		checks = append(checks, ops.DoctorCheck{Name: "kept_java", OK: true, Detail: packages.KeptJavaNotice(path)})
	}
	return checks
}

func integrityLine(st daemon.Status) string {
	i := st.Integrity
	switch {
	case i.Hold != nil:
		return "PROBLEM. " + i.Hold.Text + " Open GRAI to review the records."
	case len(i.Alarms) > 0:
		return "PROBLEM. " + i.Alarms[0].Text + " Open GRAI to review the records."
	case i.NotProtected:
		return "GRAI must start once to protect its records."
	case i.RecordProblem != "":
		return "WARNING. " + i.RecordProblem
	case !i.OK && i.Record.Where == "" && i.Seq == 0:
		return "Unavailable from this daemon (v" + st.Version + "). Run grai doctor."
	case !i.OK:
		return "PROBLEM. Open GRAI to review the records."
	default:
		return fmt.Sprintf("OK at sequence %d. Outside record in %s.", i.Seq, i.Record.Where)
	}
}

func pageChecks(s daemon.PageStatus) []ops.DoctorCheck {
	var checks []ops.DoctorCheck
	p := s.PeerCheck
	if p.Mode != "" {
		text := p.Mode
		if p.Reason != "" {
			text += ". " + p.Reason
		}
		if p.Mode == web.PeerCheckOff {
			text += ". GRAI cannot check which local user connects to its page."
		}
		if p.Degraded {
			text += fmt.Sprintf(". %d connections admitted without checking the user. Last error: %s", p.LookupFailures, p.LastLookupError)
		}
		checks = append(checks, ops.DoctorCheck{Name: "page_peer_check", OK: p.Mode != web.PeerCheckOff && !p.Degraded, Detail: text})
	}
	if s.BrowserOpener != "" || s.OpenerProblem != "" {
		text := s.BrowserOpener
		switch {
		case s.OpenerProblem != "":
			text += ". " + s.OpenerProblem
		case s.LinkInArgv:
			text += ". Other programs of this user may see the sign-in link in command arguments while the browser starts."
		default:
			text += ". The sign-in link stays out of command arguments."
		}
		checks = append(checks, ops.DoctorCheck{Name: "browser_opener", OK: s.OpenerProblem == "", Detail: text})
	}
	if !s.LastTerminalSignIn.IsZero() {
		checks = append(checks, ops.DoctorCheck{Name: "terminal_sign_in", OK: true, Detail: "Last one-time link issued to a terminal at " + s.LastTerminalSignIn.Format(time.RFC3339)})
	}
	return checks
}

func (a *App) printDiagnostics(checks []ops.DoctorCheck) {
	for _, check := range checks {
		fmt.Fprintf(a.Stdout, "%-18s %s\n", check.Name, terminalText(check.Detail))
	}
}
