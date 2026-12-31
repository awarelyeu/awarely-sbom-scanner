package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/awarelyeu/awarely-sbom-scanner/internal/api"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/automation"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/diagnostics"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/guided"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/inventory"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/producer"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/safeio"
	"github.com/awarelyeu/awarely-sbom-scanner/internal/update"
)

var version = "dev"

const help = `Awarely Scan — SBOM inventory, API check and source sync

Usage:
  awarely-scan                      Guided setup when run in a terminal
  awarely-scan guided               Guided Linux/npm/Python/Java workflow
  awarely-scan app --path DIR --output FILE [--name NAME] [--ecosystem npm|python] [--details]
  awarely-scan host --output FILE [--select 'nginx*,openssl'] [--name NAME]
  awarely-scan host --all-packages --output FILE
  awarely-scan import --input FILE --output FILE [--name NAME] [--details]
  awarely-scan validate --input FILE  Check the CycloneDX inventory profile offline
  awarely-scan inspect --input FILE [--allow-licenses MIT,Apache-2.0 [--license-expressions]] [--max-age-days 90] [--require version,purl,relationship]
  awarely-scan vex --input FILE --vex FILE --signature FILE --public-key FILE (--trust-file FILE | --fingerprint HEX --author NAME) [--report FILE] [--max-age-days 90]
  awarely-scan assess --input FILE --report REPORT.json
  awarely-scan convert --input FILE --to spdx-3.0.1|cyclonedx-1.6|cyclonedx-1.7 --output FILE --allow-loss
  awarely-scan validate --input FILE --artifact FILE --binding FILE [--signature FILE --public-key FILE]
  awarely-scan syft --ecosystem java|python|npm|other --path DIR --output FILE [--allow-download] [--details]
  awarely-scan automation enable --credentials FILE   Enable Linux systemd host sync
  awarely-scan automation status | run | disable
  awarely-scan version [--tools]
  awarely-scan update [--check | --rollback] [--version TAG] [--yes]
  awarely-scan check --input FILE --credentials FILE --output REPORT.json
  awarely-scan sync --input FILE --credentials FILE --output RECEIPT.json

app: npm lockfile v2/v3, package.json, requirements.txt in the selected directory.
     --ecosystem selects one native ecosystem; omitted means all supported manifests.
import: CycloneDX JSON from Syft or another producer; application packages only.
host: auto-detected Debian/Ubuntu (DEB), Rocky/AlmaLinux/Amazon Linux (RPM); focused selection.

Options:
  --output FILE     New CycloneDX 1.6 JSON file (required; never overwrites)
  --author NAME     Optional SBOM author for app, host, import, syft and guided
  --name NAME       Explicit application label (default: application/linux-host)
  --timeout N       Deadline in seconds, 1–300 (default: 60)
  --root DIR        Host root filesystem (default: /; also accepts offline roots)
  --select LIST     Comma-separated package names or trailing * selectors
  --all-packages    Include all installed packages (explicit opt-in)
  --verbose         Additional safe operational details (guided/collection/check/sync)
  --log-format text|events  Diagnostic text or fixed v1 codes on stderr (automation)

Exit codes: 0 selected inputs processed; 2 invalid input/error; 3 partial coverage;
            4 output error; 5 interrupted/deadline; 6 API operation failed; 7 update failed.
Native host/app/import: no network, installation, project execution, credentials or telemetry.
Guided mode: optional verified Syft preparation/execution after explicit consent.
syft: explicit noninteractive managed collection; downloads require --allow-download.
      Reuses the release-pinned verified cache; never builds or installs project dependencies.
Local collection never uses network or credentials. API operations are explicit.
check does not change saved inventory. sync replaces only the credential's source.
Credentials: protected JSON file (chmod 600), or --credentials - for stdin.
sync options: --expected-revision REV --idempotency-key KEY --allow-empty
Remote operations return 6 on failure; a successful check is not an all-clear.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	args := os.Args[1:]
	if len(args) == 0 {
		if stdinTerminal() {
			args = []string{"guided"}
		}
	}
	os.Exit(run(ctx, args, os.Stdout, os.Stderr))
}

func run(parent context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Fprint(out, help)
		return 0
	}
	if args[0] == "automation" {
		if err := automation.Run(parent, args[1:], version, os.Stdin, out, errOut); err != nil {
			fmt.Fprintln(errOut, err)
			var remote *api.RemoteError
			if errors.As(err, &remote) && (remote.Status == 401 || remote.Status == 403) {
				return 78
			}
			return 2
		}
		return 0
	}
	if args[0] == "update" {
		return update.Run(parent, args[1:], version, os.Stdin, out, errOut)
	}
	if args[0] == "install" && len(args) == 1 {
		return update.Install(parent, version, os.Stdin, out, errOut)
	}
	if args[0] == "guided" {
		fs := flag.NewFlagSet("guided", flag.ContinueOnError)
		author := authorFlag(fs)
		fs.SetOutput(io.Discard)
		var logging diagnostics.Options
		logging.Flags(fs)
		if fs.Parse(args[1:]) != nil || fs.NArg() != 0 || !logging.Valid() || logging.Format != "text" {
			fmt.Fprintln(errOut, "Use guided [--verbose] [--author NAME]. Use host/app/import/check/sync for automation.")
			return 2
		}
		_, noColor := os.LookupEnv("NO_COLOR")
		color := false
		if f, ok := out.(*os.File); ok {
			color = fileTerminal(f) && !noColor && os.Getenv("TERM") != "dumb"
		}
		parent = diagnostics.With(parent, errOut, logging)
		diagnostics.Runtime(parent, version, producer.Version, runtime.GOOS+"/"+runtime.GOARCH)
		if logging.Format == "events" {
			errOut = io.Discard
		}
		return guided.RunWithAuthor(parent, os.Stdin, out, errOut, version, color, *author)
	}
	if args[0] == "version" {
		if len(args) > 2 || (len(args) == 2 && args[1] != "--tools") {
			fmt.Fprintln(errOut, "Usage: awarely-scan version [--tools]")
			return 2
		}
		fmt.Fprintln(out, "awarely-scan", version)
		if len(args) == 2 {
			fmt.Fprintln(out, "Managed Syft:", producer.Version, "(pinned to this Awarely release)")
		}
		return 0
	}
	if args[0] == "vex" || args[0] == "assess" || args[0] == "inspect" || args[0] == "convert" {
		return review(parent, args, out, errOut)
	}
	if args[0] == "validate" {
		return runValidate(parent, args[1:], out, errOut)
	}
	if args[0] == "check" || args[0] == "sync" {
		return runRemote(parent, args, out, errOut)
	}
	if args[0] == "syft" {
		return runSyft(parent, args[1:], errOut)
	}
	mode := args[0]
	if mode != "app" && mode != "host" && mode != "import" {
		fmt.Fprint(errOut, help)
		return 2
	}
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var logging diagnostics.Options
	logging.Flags(fs)
	output := fs.String("output", "", "output")
	name := fs.String("name", "", "name")
	author := authorFlag(fs)
	timeout := fs.Int("timeout", 60, "deadline")
	var path, selection, ecosystem string
	var all, details bool
	if mode == "app" {
		fs.BoolVar(&details, "details", false, "include npm lock dependency and package evidence")
		fs.StringVar(&path, "path", ".", "application directory")
		fs.StringVar(&ecosystem, "ecosystem", "", "optional native ecosystem: npm or python")
	} else if mode == "import" {
		fs.BoolVar(&details, "details", false, "retain resolvable local dependency edges and selected evidence")
		fs.StringVar(&path, "input", "", "selected CycloneDX SBOM")
	} else {
		fs.StringVar(&path, "root", "/", "Linux root")
		fs.StringVar(&selection, "select", inventory.DefaultSelection, "package selection")
		fs.BoolVar(&all, "all-packages", false, "all packages")
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, help)
			return 0
		}
		fmt.Fprintln(errOut, "Invalid arguments. Run awarely-scan help.")
		return 2
	}
	if !logging.Valid() || (mode == "import" && path == "") || fs.NArg() != 0 || *output == "" || *output == "-" || *timeout < 1 || *timeout > 300 {
		fmt.Fprintln(errOut, "Provide --output FILE and a timeout between 1 and 300 seconds; positional arguments are not accepted.")
		return 2
	}
	if all {
		selectedExplicitly := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "select" {
				selectedExplicitly = true
			}
		})
		if selectedExplicitly {
			fmt.Fprintln(errOut, "Choose either --select or --all-packages.")
			return 2
		}
	}
	if ecosystem != "" && ecosystem != "npm" && ecosystem != "python" {
		fmt.Fprintln(errOut, "Choose --ecosystem npm or python for native application collection.")
		return 2
	}
	if *name == "" {
		*name = "application"
		if mode == "host" {
			*name = "linux-host"
		}
	}
	if !inventory.ValidText(*name, 120) {
		fmt.Fprintln(errOut, "Invalid application name.")
		return 2
	}
	parent = diagnostics.With(parent, errOut, logging)
	diagnostics.Runtime(parent, version, producer.Version, runtime.GOOS+"/"+runtime.GOARCH)
	if logging.Format == "events" {
		errOut = io.Discard
	}
	defer diagnostics.Duration(parent, time.Now())
	diagnostics.Event(parent, "VALIDATING")
	diagnostics.Event(parent, "OFFLINE_COLLECTION")
	ctx, cancel := context.WithTimeout(parent, time.Duration(*timeout)*time.Second)
	defer cancel()
	var r inventory.Result
	var err error
	stopProgress := diagnostics.Step(ctx, "COLLECTING")
	if mode == "app" {
		r, err = inventory.AppWithDetails(ctx, path, ecosystem, details)
	} else if mode == "import" {
		r, err = inventory.ImportWithDetails(ctx, path, details)
	} else {
		r, err = inventory.Host(ctx, path, selection, all)
	}
	stopProgress()
	if ctx.Err() != nil {
		diagnostics.Failure(ctx, "INTERRUPTED")
		fmt.Fprintln(errOut, "Scan interrupted or deadline exceeded; no inventory written.")
		return 5
	}
	if err != nil {
		diagnostics.Failure(ctx, "COLLECTION_FAILED")
		fmt.Fprintln(errOut, "Scan failed:", err)
		return 2
	}
	r.Author = *author
	return publishInventory(ctx, r, *name, *output, errOut)
}

func runValidate(parent context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	input := fs.String("input", "", "selected CycloneDX SBOM")
	var artifact, binding, signature, publicKey string
	for name, dest := range map[string]*string{"artifact": &artifact, "binding": &binding, "signature": &signature, "public-key": &publicKey} {
		fs.Func(name, "selected release file", func(s string) error {
			if *dest != "" || strings.TrimSpace(s) == "" {
				return errors.New("select each file once")
			}
			*dest = s
			return nil
		})
	}
	timeout := fs.Int("timeout", 60, "deadline")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, help)
		return 0
	} else if err != nil || fs.NArg() != 0 || *input == "" || *timeout < 1 || *timeout > 300 || (artifact == "") != (binding == "") ||
		(signature == "") != (publicKey == "") || (signature != "" && binding == "") {
		fmt.Fprintln(errOut, "Usage: awarely-scan validate --input FILE [--artifact FILE --binding FILE [--signature FILE --public-key FILE]] [--timeout 1-300]")
		return 2
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(*timeout)*time.Second)
	defer cancel()
	data, err := inventory.ReadSBOMFile(ctx, *input)
	if err == nil && artifact != "" {
		var verify func([]byte) error
		if signature != "" {
			verify = releaseVerifier(ctx, publicKey, signature)
		}
		err = inventory.ValidateRelease(ctx, data, artifact, binding, verify)
	} else if err == nil {
		err = inventory.ValidateSBOM(ctx, data)
	}
	if ctx.Err() != nil {
		fmt.Fprintln(errOut, "Validation interrupted or deadline exceeded.")
		return 5
	}
	if err != nil {
		fmt.Fprintln(errOut, "Inventory validation failed:", err)
		return 2
	}
	if signature != "" {
		fmt.Fprintln(out, "Build SBOM and artifact SHA-256 verified. Binding signature matches the supplied P-256 public key. Coverage was not assessed.")
	} else if artifact != "" {
		fmt.Fprintln(out, "Build SBOM and artifact SHA-256, release, source revision and target match the supplied binding. Coverage and authenticity were not assessed.")
	} else {
		fmt.Fprintln(out, "CycloneDX inventory profile checks passed. Coverage and authenticity were not assessed.")
	}
	return 0
}

func authorFlag(fs *flag.FlagSet) *string {
	var author string
	fs.Func("author", "optional SBOM author", func(value string) error {
		if author != "" || !inventory.ValidText(value, 120) || strings.TrimSpace(value) == "" {
			return errors.New("expected one author name of 1–120 bytes without control characters")
		}
		author = strings.TrimSpace(value)
		return nil
	})
	return &author
}

func publishInventory(ctx context.Context, r inventory.Result, name, output string, errOut io.Writer) int {
	diagnostics.Event(ctx, "SAVING")
	b, err := inventory.Marshal(r, name, version, time.Now())
	if err != nil {
		diagnostics.Failure(ctx, "COLLECTION_FAILED")
		fmt.Fprintln(errOut, "Cannot generate inventory:", err)
		return 2
	}
	if ctx.Err() != nil {
		diagnostics.Failure(ctx, "INTERRUPTED")
		fmt.Fprintln(errOut, "Deadline exceeded; no inventory written.")
		return 5
	}
	if err = safeio.WriteNew(output, b); err != nil {
		diagnostics.Failure(ctx, "OUTPUT_FAILED")
		fmt.Fprintln(errOut, "Cannot publish output; choose a new file in a writable directory.")
		return 4
	}
	fmt.Fprintf(errOut, "Saved inventory: %q\n", output)
	fmt.Fprintln(errOut, "SBOM type:", r.TypeLabel())
	fmt.Fprintf(errOut, "Wrote %d unique components from %d selected inputs. No data was sent.\n", len(r.Components), len(r.Inputs))
	for _, notice := range r.Notices {
		fmt.Fprintln(errOut, "Notice:", notice)
	}
	if len(r.Warnings) > 0 {
		for _, w := range r.Warnings {
			fmt.Fprintln(errOut, "Coverage warning:", w)
		}
		fmt.Fprintln(errOut, "Partial inventory: review coverage before importing. This is not a vulnerability check.")
		return 3
	}
	fmt.Fprintln(errOut, "Coverage applies only to the selected inputs, not to the complete host or application. This is not a vulnerability check.")
	return 0
}

func runRemote(parent context.Context, args []string, out, errOut io.Writer) int {
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var logging diagnostics.Options
	logging.Flags(fs)
	input := fs.String("input", "", "SBOM")
	credentials := fs.String("credentials", "", "protected credentials")
	output := fs.String("output", "", "result")
	revision := fs.String("expected-revision", "", "revision")
	key := fs.String("idempotency-key", "", "retry key")
	empty := fs.Bool("allow-empty", false, "confirm empty source")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(out, help)
			return 0
		}
		fmt.Fprintln(errOut, "Invalid remote arguments. Run awarely-scan help.")
		return 2
	}
	if !logging.Valid() || fs.NArg() != 0 || *input == "" || *credentials == "" || *output == "" || *output == "-" {
		fmt.Fprintln(errOut, "Remote commands require --input, --credentials and a new --output file.")
		return 2
	}
	if args[0] == "check" && (*revision != "" || *key != "" || *empty) {
		fmt.Fprintln(errOut, "Revision, idempotency and empty confirmation options apply only to sync.")
		return 2
	}
	parent = diagnostics.With(parent, errOut, logging)
	diagnostics.Runtime(parent, version, producer.Version, runtime.GOOS+"/"+runtime.GOARCH)
	if logging.Format == "events" {
		errOut = io.Discard
	}
	defer diagnostics.Duration(parent, time.Now())
	diagnostics.Event(parent, "VALIDATING")
	if _, err := os.Lstat(*output); !errors.Is(err, os.ErrNotExist) {
		diagnostics.Failure(parent, "OUTPUT_FAILED")
		fmt.Fprintln(errOut, "Choose a new output file before contacting the API.")
		return 4
	}
	ctx, cancel := context.WithTimeout(parent, 90*time.Second)
	defer cancel()
	snapshot, err := api.ReadSnapshot(ctx, *input)
	if err != nil {
		diagnostics.Failure(ctx, "INVALID_INVENTORY")
		fmt.Fprintln(errOut, "Invalid local inventory:", err)
		return 2
	}
	snapshot.CollectorVersion = version
	c, err := api.ReadCredentials(ctx, *credentials, os.Stdin)
	if err != nil {
		diagnostics.Failure(ctx, "CREDENTIAL_FILE_INVALID")
		fmt.Fprintln(errOut, "Credentials rejected:", err)
		return 2
	}
	phase := "CHECKING"
	if args[0] == "sync" {
		phase = "SYNCING"
	}
	stopProgress := diagnostics.Step(ctx, phase)
	client := api.NewClient(c)
	var result []byte
	if args[0] == "check" {
		result, err = client.Check(ctx, snapshot)
	} else {
		result, err = client.Sync(ctx, snapshot, *revision, *key, *empty)
	}
	stopProgress()
	if err != nil {
		api.Diagnose(ctx, err)
		fmt.Fprintln(errOut, "Remote operation failed:", err)
		if ctx.Err() != nil {
			return 5
		}
		return 6
	}
	diagnostics.Event(ctx, "SAVING")
	if err = safeio.WriteNew(*output, append(result, '\n')); err != nil {
		diagnostics.Failure(ctx, "OUTPUT_FAILED")
		fmt.Fprintln(errOut, "The API operation completed, but its result could not be saved. Check destination permissions; a sync may already be committed.")
		return 4
	}
	if args[0] == "check" {
		diagnostics.Summary(ctx, result)
		fmt.Fprintln(errOut, "Complete check report saved. Review matches and unevaluated components. Saved inventory was not changed.")
	} else {
		fmt.Fprintln(errOut, "Source inventory synchronized. Commit receipt saved. Other sources were preserved.")
	}
	fmt.Fprintf(errOut, "Saved report: %q\n", *output)
	return 0
}
