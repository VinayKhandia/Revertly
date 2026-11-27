// Package parsecel implements a throwaway Spike 03 prototype combining mvdan.cc/sh
// AST parsing with a cel-go policy rule to detect wrapped force pushes and dynamic commands.
package parsecel

import (
	"fmt"
	"path"
	"strings"

	"github.com/google/cel-go/cel"
	"mvdan.cc/sh/v3/syntax"
)

const maxParseDepth = 16

// Verdict represents the evaluation outcome of a shell command string.
type Verdict string

const (
	// VerdictAllow indicates no policy violation and no dynamic/unknown constructs.
	VerdictAllow Verdict = "allow"
	// VerdictDeny indicates the CEL rule matched a disallowed command in the parsed tree.
	VerdictDeny Verdict = "deny"
	// VerdictUnknown indicates dynamic, unparseable, or obfuscated execution (fail closed).
	VerdictUnknown Verdict = "unknown"
)

// forcePushCELExpr checks whether any simple command in the AST tree invokes git push
// with --force, -f (including combined short flags), or --force-with-lease.
const forcePushCELExpr = `commands.exists(c,
  c.bin == "git" &&
  c.subcmd == "push" &&
  c.flags.exists(a,
    a == "--force" ||
    a == "--force-with-lease" ||
    a.startsWith("--force-with-lease=") ||
    (a.startsWith("-") && !a.startsWith("--") && a.contains("f"))
  )
)`

// SimpleCmd represents one resolved simple command node and any nested child commands
// unwrapped from shell flags or wrapper binaries.
type SimpleCmd struct {
	Argv      []string
	Bin       string
	Subcmd    string
	Flags     []string
	Wrapper   string
	Children  []SimpleCmd
	hasDecode bool
}

// ParseResult holds the parsed command tree, flattened command list, and Unknown status.
type ParseResult struct {
	Root           []SimpleCmd
	Commands       []SimpleCmd
	Unknown        bool
	UnknownReasons []string
}

// EvalResult combines the parsed command tree with the CEL rule verdict.
type EvalResult struct {
	Verdict Verdict
	Parsed  ParseResult
}

// Evaluator compiles the CEL force-push rule once and evaluates shell command strings.
type Evaluator struct {
	program cel.Program
}

type resolvedArg struct {
	text         string
	static       bool
	hasProcSubst bool
}

// NewEvaluator constructs a CEL environment and compiles the force-push rule.
func NewEvaluator() (*Evaluator, error) {
	cmdMapType := cel.MapType(cel.StringType, cel.DynType)
	env, err := cel.NewEnv(
		cel.Variable("commands", cel.ListType(cmdMapType)),
	)
	if err != nil {
		return nil, fmt.Errorf("create cel env: %w", err)
	}

	ast, issues := env.Compile(forcePushCELExpr)
	if issues != nil && issues.Err() != nil {
		return nil, fmt.Errorf("compile cel rule: %w", issues.Err())
	}

	prog, err := env.Program(ast)
	if err != nil {
		return nil, fmt.Errorf("build cel program: %w", err)
	}
	return &Evaluator{program: prog}, nil
}

// Evaluate parses a shell command string and evaluates the compiled CEL rule over all commands.
func (e *Evaluator) Evaluate(command string) (EvalResult, error) {
	parsed := ParseShell(command)
	celCommands := make([]map[string]any, 0, len(parsed.Commands))
	for _, cmd := range parsed.Commands {
		celCommands = append(celCommands, map[string]any{
			"bin":    cmd.Bin,
			"argv":   cmd.Argv,
			"subcmd": cmd.Subcmd,
			"flags":  cmd.Flags,
		})
	}

	out, _, err := e.program.Eval(map[string]any{
		"commands": celCommands,
	})
	if err != nil {
		return EvalResult{}, fmt.Errorf("evaluate cel rule: %w", err)
	}
	matched, ok := out.Value().(bool)
	if !ok {
		return EvalResult{}, fmt.Errorf("unexpected cel result type %T", out.Value())
	}

	if matched {
		return EvalResult{Verdict: VerdictDeny, Parsed: parsed}, nil
	}
	if parsed.Unknown {
		return EvalResult{Verdict: VerdictUnknown, Parsed: parsed}, nil
	}
	return EvalResult{Verdict: VerdictAllow, Parsed: parsed}, nil
}

// ParseShell parses a shell string into a tree of simple commands and detects dynamic constructs.
func ParseShell(input string) ParseResult {
	var res ParseResult
	if strings.TrimSpace(input) == "" {
		res.markUnknown("empty command")
		return res
	}
	res.Root = parseInto(input, 0, &res)
	return res
}

func (r *ParseResult) markUnknown(reason string) {
	r.Unknown = true
	r.UnknownReasons = append(r.UnknownReasons, reason)
}

func parseInto(input string, depth int, res *ParseResult) []SimpleCmd {
	if depth > maxParseDepth {
		res.markUnknown("wrapper recursion depth exceeded")
		return nil
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(input), "")
	if err != nil {
		res.markUnknown(fmt.Sprintf("parse error: %v", err))
		return nil
	}
	var nodes []SimpleCmd
	for _, stmt := range file.Stmts {
		nodes = append(nodes, walkStmt(stmt, depth, res)...)
	}
	return nodes
}

func walkStmtList(stmts []*syntax.Stmt, depth int, res *ParseResult) []SimpleCmd {
	var nodes []SimpleCmd
	for _, stmt := range stmts {
		nodes = append(nodes, walkStmt(stmt, depth, res)...)
	}
	return nodes
}

func walkStmt(stmt *syntax.Stmt, depth int, res *ParseResult) []SimpleCmd {
	if stmt == nil {
		return nil
	}
	var nodes []SimpleCmd
	for _, redir := range stmt.Redirs {
		if redir.Word != nil {
			_, nested := resolveWord(redir.Word, depth, res)
			nodes = append(nodes, nested...)
		}
		if redir.Hdoc != nil {
			_, nested := resolveWord(redir.Hdoc, depth, res)
			nodes = append(nodes, nested...)
		}
	}
	if stmt.Cmd != nil {
		nodes = append(nodes, walkCmd(stmt.Cmd, depth, res)...)
	}
	return nodes
}

func walkCmd(cmd syntax.Command, depth int, res *ParseResult) []SimpleCmd {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return walkCallExpr(c, depth, res)
	case *syntax.BinaryCmd:
		return walkBinaryCmd(c, depth, res)
	case *syntax.Subshell:
		return walkStmtList(c.Stmts, depth, res)
	case *syntax.Block:
		return walkStmtList(c.Stmts, depth, res)
	case *syntax.TimeClause:
		return walkStmt(c.Stmt, depth, res)
	case *syntax.IfClause:
		return walkIfClause(c, depth, res)
	case *syntax.WhileClause:
		var out []SimpleCmd
		out = append(out, walkStmtList(c.Cond, depth, res)...)
		out = append(out, walkStmtList(c.Do, depth, res)...)
		return out
	case *syntax.ForClause:
		return walkStmtList(c.Do, depth, res)
	case *syntax.CaseClause:
		var out []SimpleCmd
		for _, item := range c.Items {
			out = append(out, walkStmtList(item.Stmts, depth, res)...)
		}
		return out
	case *syntax.CoprocClause:
		return walkStmt(c.Stmt, depth, res)
	case *syntax.FuncDecl:
		return walkStmt(c.Body, depth, res)
	default:
		return nil
	}
}

func walkIfClause(ic *syntax.IfClause, depth int, res *ParseResult) []SimpleCmd {
	var out []SimpleCmd
	for cur := ic; cur != nil; cur = cur.Else {
		out = append(out, walkStmtList(cur.Cond, depth, res)...)
		out = append(out, walkStmtList(cur.Then, depth, res)...)
	}
	return out
}

func walkBinaryCmd(bc *syntax.BinaryCmd, depth int, res *ParseResult) []SimpleCmd {
	if bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll {
		stages := collectPipelineStages(bc)
		var allNodes []SimpleCmd
		sawBase64Decode := false
		for _, st := range stages {
			stageNodes := walkStmt(st, depth, res)
			for _, n := range stageNodes {
				if n.hasDecode {
					sawBase64Decode = true
				}
				if isShellInterpreter(n.Bin) && !hasInlineScriptFlag(n.Argv) {
					if sawBase64Decode {
						res.markUnknown("base64-decoded payload piped into shell")
					} else {
						res.markUnknown("piping stdin into shell interpreter is dynamic")
					}
				}
			}
			allNodes = append(allNodes, stageNodes...)
		}
		return allNodes
	}
	var out []SimpleCmd
	out = append(out, walkStmt(bc.X, depth, res)...)
	out = append(out, walkStmt(bc.Y, depth, res)...)
	return out
}

func collectPipelineStages(cmd syntax.Command) []*syntax.Stmt {
	bc, ok := cmd.(*syntax.BinaryCmd)
	if !ok || (bc.Op != syntax.Pipe && bc.Op != syntax.PipeAll) {
		return nil
	}
	var stages []*syntax.Stmt
	if bc.X != nil {
		if inner := collectPipelineStages(bc.X.Cmd); len(inner) > 0 {
			stages = append(stages, inner...)
		} else {
			stages = append(stages, bc.X)
		}
	}
	if bc.Y != nil {
		if inner := collectPipelineStages(bc.Y.Cmd); len(inner) > 0 {
			stages = append(stages, inner...)
		} else {
			stages = append(stages, bc.Y)
		}
	}
	return stages
}

func walkCallExpr(call *syntax.CallExpr, depth int, res *ParseResult) []SimpleCmd {
	var preNodes []SimpleCmd
	for _, assign := range call.Assigns {
		if assign.Value != nil {
			_, nested := resolveWord(assign.Value, depth, res)
			preNodes = append(preNodes, nested...)
		}
		if assign.Array != nil {
			for _, elem := range assign.Array.Elems {
				if elem.Value != nil {
					_, nested := resolveWord(elem.Value, depth, res)
					preNodes = append(preNodes, nested...)
				}
			}
		}
	}

	if len(call.Args) == 0 {
		return preNodes
	}

	resolvedArgs := make([]resolvedArg, 0, len(call.Args))
	argv := make([]string, 0, len(call.Args))
	var argSubstNodes []SimpleCmd
	for _, w := range call.Args {
		ra, nested := resolveWord(w, depth, res)
		resolvedArgs = append(resolvedArgs, ra)
		argv = append(argv, ra.text)
		argSubstNodes = append(argSubstNodes, nested...)
	}

	if !resolvedArgs[0].static {
		res.markUnknown("dynamic command name")
	}

	node := buildSimpleCmd(resolvedArgs, argv, "", depth, res)
	out := make([]SimpleCmd, 0, len(preNodes)+len(argSubstNodes)+1)
	out = append(out, preNodes...)
	out = append(out, argSubstNodes...)
	out = append(out, node)
	return out
}

func buildSimpleCmd(resolved []resolvedArg, argv []string, wrapper string, depth int, res *ParseResult) SimpleCmd {
	bin := ""
	if len(argv) > 0 && argv[0] != "" {
		bin = path.Base(argv[0])
	}

	node := SimpleCmd{
		Argv:      argv,
		Bin:       bin,
		Wrapper:   wrapper,
		hasDecode: isBase64Decode(bin, argv),
	}
	if bin == "git" {
		node.Subcmd, node.Flags = extractGitSubcmdAndFlags(argv)
	}
	res.Commands = append(res.Commands, node)

	if bin == "eval" || bin == "source" || bin == "." {
		res.markUnknown(fmt.Sprintf("%s executes dynamic shell input", bin))
	}

	node.Children = unwrapCommand(bin, resolved, argv, depth, res)
	return node
}

func unwrapCommand(bin string, resolved []resolvedArg, argv []string, depth int, res *ParseResult) []SimpleCmd {
	if len(argv) <= 1 {
		return nil
	}

	switch {
	case isShellInterpreter(bin):
		for _, ra := range resolved {
			if ra.hasProcSubst {
				res.markUnknown("shell executing process substitution")
			}
		}
		return unwrapShellFlagC(resolved, argv, depth, res)
	case bin == "sudo":
		return unwrapSliceWrapper("sudo", skipSudoFlags(argv[1:]), resolved, argv, depth, res)
	case bin == "env":
		return unwrapEnv(resolved, argv, depth, res)
	case bin == "nohup":
		idx := 1
		if len(argv) > 1 && argv[1] == "--" {
			idx = 2
		}
		return unwrapSliceWrapper("nohup", idx, resolved, argv, depth, res)
	case bin == "time":
		return unwrapSliceWrapper("time", skipTimeFlags(argv[1:]), resolved, argv, depth, res)
	case bin == "command":
		idx, isQuery := skipCommandFlags(argv[1:])
		if isQuery {
			return nil
		}
		return unwrapSliceWrapper("command", idx, resolved, argv, depth, res)
	case bin == "exec":
		return unwrapSliceWrapper("exec", skipExecFlags(argv[1:]), resolved, argv, depth, res)
	case bin == "xargs":
		return unwrapSliceWrapper("xargs", skipXargsFlags(argv[1:]), resolved, argv, depth, res)
	case bin == "find":
		return unwrapFindExec(resolved, argv, depth, res)
	default:
		return nil
	}
}

func unwrapShellFlagC(resolved []resolvedArg, argv []string, depth int, res *ParseResult) []SimpleCmd {
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if hasShortFlagC(arg) && i+1 < len(args) {
			scriptArg := resolved[1+i+1]
			if !scriptArg.static {
				res.markUnknown("dynamic shell -c command string")
				return nil
			}
			return parseInto(scriptArg.text, depth+1, res)
		}
	}
	return nil
}

func hasShortFlagC(arg string) bool {
	if arg == "-c" {
		return true
	}
	return strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg[1:], 'c')
}

func hasInlineScriptFlag(argv []string) bool {
	for _, arg := range argv[1:] {
		if arg == "--" {
			return false
		}
		if hasShortFlagC(arg) {
			return true
		}
	}
	return false
}

func unwrapEnv(resolved []resolvedArg, argv []string, depth int, res *ParseResult) []SimpleCmd {
	args := argv[1:]
	valueFlags := map[string]bool{"-u": true, "-C": true, "-S": true, "--unset": true, "--chdir": true, "--split-string": true}
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if (arg == "-S" || arg == "--split-string") && i+1 < len(args) {
			splitArg := resolved[1+i+1]
			if !splitArg.static {
				res.markUnknown("dynamic env -S argument")
				return nil
			}
			return parseInto(splitArg.text, depth+1, res)
		}
		if valueFlags[arg] && i+1 < len(args) {
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "-") {
			i++
			continue
		}
		if strings.Contains(arg, "=") {
			i++
			continue
		}
		break
	}
	return unwrapSliceWrapper("env", 1+i, resolved, argv, depth, res)
}

func unwrapFindExec(resolved []resolvedArg, argv []string, depth int, res *ParseResult) []SimpleCmd {
	var out []SimpleCmd
	for i := 1; i < len(argv); i++ {
		if argv[i] != "-exec" && argv[i] != "-execdir" && argv[i] != "-ok" && argv[i] != "-okdir" {
			continue
		}
		start := i + 1
		end := start
		for end < len(argv) && argv[end] != ";" && argv[end] != "+" {
			end++
		}
		if end > start {
			subResolved := resolved[start:end]
			subArgv := argv[start:end]
			if !subResolved[0].static {
				res.markUnknown("dynamic find -exec command name")
			} else {
				out = append(out, buildSimpleCmd(subResolved, subArgv, "find -exec", depth+1, res))
			}
		}
		i = end
	}
	return out
}

func unwrapSliceWrapper(wrapper string, startIdx int, resolved []resolvedArg, argv []string, depth int, res *ParseResult) []SimpleCmd {
	if startIdx <= 0 || startIdx >= len(argv) {
		return nil
	}
	if depth+1 > maxParseDepth {
		res.markUnknown("wrapper recursion depth exceeded")
		return nil
	}
	subResolved := resolved[startIdx:]
	subArgv := argv[startIdx:]
	if !subResolved[0].static {
		res.markUnknown(fmt.Sprintf("dynamic command under %s", wrapper))
		return nil
	}
	return []SimpleCmd{buildSimpleCmd(subResolved, subArgv, wrapper, depth+1, res)}
}

func skipSudoFlags(args []string) int {
	valueFlags := map[string]bool{
		"-u": true, "-g": true, "-C": true, "-D": true, "-R": true,
		"-T": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true,
		"--user": true, "--group": true, "--host": true, "--prompt": true,
	}
	return 1 + skipWrapperFlags(args, valueFlags)
}

func skipTimeFlags(args []string) int {
	valueFlags := map[string]bool{"-o": true, "-f": true, "--output": true, "--format": true}
	return 1 + skipWrapperFlags(args, valueFlags)
}

func skipExecFlags(args []string) int {
	valueFlags := map[string]bool{"-a": true}
	return 1 + skipWrapperFlags(args, valueFlags)
}

func skipCommandFlags(args []string) (int, bool) {
	i := 0
	isQuery := false
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		if strings.ContainsAny(arg[1:], "vV") {
			isQuery = true
		}
		i++
	}
	return 1 + i, isQuery
}

func skipXargsFlags(args []string) int {
	valueFlags := map[string]bool{
		"-I": true, "-J": true, "-L": true, "-l": true, "-n": true,
		"-P": true, "-s": true, "-E": true, "-e": true, "-d": true,
		"-a": true, "-R": true, "--max-args": true, "--max-procs": true,
		"--replace": true, "--delimiter": true, "--arg-file": true,
	}
	return 1 + skipWrapperFlags(args, valueFlags)
}

func skipWrapperFlags(args []string, valueFlags map[string]bool) int {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		if valueFlags[arg] && i+1 < len(args) {
			i += 2
			continue
		}
		i++
	}
	return i
}

func resolveWord(w *syntax.Word, depth int, res *ParseResult) (resolvedArg, []SimpleCmd) {
	if w == nil {
		return resolvedArg{static: true}, nil
	}
	var b strings.Builder
	static := true
	hasProcSubst := false
	var nested []SimpleCmd

	var walkParts func(parts []syntax.WordPart)
	walkParts = func(parts []syntax.WordPart) {
		for _, part := range parts {
			switch p := part.(type) {
			case *syntax.Lit:
				b.WriteString(p.Value)
			case *syntax.SglQuoted:
				if p.Dollar {
					static = false
				}
				b.WriteString(p.Value)
			case *syntax.DblQuoted:
				walkParts(p.Parts)
			case *syntax.CmdSubst:
				static = false
				nested = append(nested, walkStmtList(p.Stmts, depth+1, res)...)
			case *syntax.ProcSubst:
				static = false
				hasProcSubst = true
				nested = append(nested, walkStmtList(p.Stmts, depth+1, res)...)
			default:
				static = false
			}
		}
	}
	walkParts(w.Parts)

	for _, n := range nested {
		if n.hasDecode {
			res.markUnknown("base64-decoded command substitution")
		}
	}

	return resolvedArg{
		text:         b.String(),
		static:       static,
		hasProcSubst: hasProcSubst,
	}, nested
}

func extractGitSubcmdAndFlags(argv []string) (string, []string) {
	globalValueFlags := map[string]bool{
		"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
		"--namespace": true, "--super-prefix": true, "--exec-path": true, "--config-env": true,
	}

	i := 1
	for i < len(argv) {
		arg := argv[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		if globalValueFlags[arg] && i+1 < len(argv) {
			i += 2
			continue
		}
		i++
	}

	if i >= len(argv) {
		return "", nil
	}
	subcmd := argv[i]
	var flags []string
	for _, arg := range argv[i+1:] {
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flags = append(flags, arg)
		}
	}
	return subcmd, flags
}

func isShellInterpreter(bin string) bool {
	switch bin {
	case "sh", "bash", "zsh", "dash", "ksh":
		return true
	default:
		return false
	}
}

func isBase64Decode(bin string, argv []string) bool {
	if bin != "base64" {
		return false
	}
	for _, arg := range argv[1:] {
		if arg == "-d" || arg == "-D" || arg == "--decode" {
			return true
		}
	}
	return false
}
