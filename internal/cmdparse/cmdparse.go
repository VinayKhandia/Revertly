package cmdparse

import (
	"fmt"
	"path"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

const (
	maxInputBytes = 64 * 1024 // 64KB cap
	maxParseDepth = 8         // recursion depth limit
	maxASTNodes   = 2000      // node count cap
)

// Node is a node in the analyzed shell command tree.
type Node interface {
	isNode()
	IsUnknown() bool
}

// Redirect represents an I/O redirection target attached to a command.
type Redirect struct {
	Op     string
	Target string
}

// Simple represents a single command invocation with argv, env assignments, and redirects.
type Simple struct {
	Argv       []string
	Bin        string
	Subcmd     string
	Flags      []string
	Env        []string
	Redirects  []Redirect
	InlineCode bool
	Code       string
	Unknown    bool
	Reason     string
	Children   []Node
	hasDecode  bool
}

func (Simple) isNode() {}

// IsUnknown reports whether this Simple node or its classification is Unknown.
func (s Simple) IsUnknown() bool { return s.Unknown }

// Pipeline represents a pipeline of commands connected by | or |&.
type Pipeline struct {
	Stages  []Node
	Unknown bool
	Reason  string
}

func (Pipeline) isNode() {}

// IsUnknown reports whether this Pipeline is Unknown.
func (p Pipeline) IsUnknown() bool { return p.Unknown }

// List represents a sequential or boolean list of statements (&&, ||, ;, &).
type List struct {
	Op      string
	Items   []Node
	Unknown bool
	Reason  string
}

func (List) isNode() {}

// IsUnknown reports whether this List is Unknown.
func (l List) IsUnknown() bool { return l.Unknown }

// Subshell represents a parenthesized subshell or brace group.
type Subshell struct {
	Body    []Node
	Unknown bool
	Reason  string
}

func (Subshell) isNode() {}

// IsUnknown reports whether this Subshell is Unknown.
func (s Subshell) IsUnknown() bool { return s.Unknown }

// Tree is the root result of Analyze.
type Tree struct {
	Root    []Node
	Unknown bool
	Reason  string
}

// Walk traverses every node in the tree in pre-order until fn returns false.
func (t Tree) Walk(fn func(Node) bool) {
	var visit func(n Node) bool
	visit = func(n Node) bool {
		if n == nil {
			return true
		}
		if !fn(n) {
			return false
		}
		switch v := n.(type) {
		case Simple:
			for _, c := range v.Children {
				if !visit(c) {
					return false
				}
			}
		case Pipeline:
			for _, st := range v.Stages {
				if !visit(st) {
					return false
				}
			}
		case List:
			for _, it := range v.Items {
				if !visit(it) {
					return false
				}
			}
		case Subshell:
			for _, b := range v.Body {
				if !visit(b) {
					return false
				}
			}
		}
		return true
	}
	for _, r := range t.Root {
		if !visit(r) {
			return
		}
	}
}

// AllSimple returns all Simple nodes in pre-order.
func (t Tree) AllSimple() []Simple {
	var out []Simple
	t.Walk(func(n Node) bool {
		if s, ok := n.(Simple); ok {
			out = append(out, s)
		}
		return true
	})
	return out
}

// HasUnknown reports whether the tree or any node in it is Unknown.
func (t Tree) HasUnknown() bool {
	if t.Unknown {
		return true
	}
	found := false
	t.Walk(func(n Node) bool {
		if n.IsUnknown() {
			found = true
			return false
		}
		return true
	})
	return found
}

type analyzer struct {
	nodes   int
	unknown bool
	reasons []string
}

func (a *analyzer) markUnknown(reason string) {
	a.unknown = true
	a.reasons = append(a.reasons, reason)
}

func (a *analyzer) countNode() bool {
	a.nodes++
	if a.nodes > maxASTNodes {
		a.markUnknown("AST node limit exceeded")
		return false
	}
	return true
}

// Analyze parses cmd into a Tree of Simple, Pipeline, List, and Subshell nodes.
// It never panics and fails closed (Unknown=true) on oversized, unparseable, or dynamic inputs.
func Analyze(cmd string) (Tree, error) {
	if len(cmd) > maxInputBytes {
		return Tree{Unknown: true, Reason: "command exceeds 64KB limit"}, nil
	}
	if strings.TrimSpace(cmd) == "" {
		return Tree{Unknown: true, Reason: "empty command"}, nil
	}

	a := &analyzer{}
	root := a.parseInto(cmd, 0)
	return Tree{
		Root:    root,
		Unknown: a.unknown,
		Reason:  strings.Join(a.reasons, "; "),
	}, nil
}

func (a *analyzer) parseInto(input string, depth int) []Node {
	if depth > maxParseDepth {
		a.markUnknown("wrapper recursion depth limit (8) exceeded")
		return nil
	}
	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(input), "")
	if err != nil {
		a.markUnknown(fmt.Sprintf("parse error: %v", err))
		return nil
	}
	var nodes []Node
	for _, stmt := range file.Stmts {
		if !a.countNode() {
			break
		}
		nodes = append(nodes, a.walkStmt(stmt, depth)...)
	}
	if len(file.Stmts) == 0 {
		a.markUnknown("no executable statements in command")
	}
	return nodes
}

func (a *analyzer) walkStmtList(stmts []*syntax.Stmt, depth int) []Node {
	var nodes []Node
	for _, stmt := range stmts {
		if !a.countNode() {
			break
		}
		nodes = append(nodes, a.walkStmt(stmt, depth)...)
	}
	return nodes
}

func (a *analyzer) walkStmt(stmt *syntax.Stmt, depth int) []Node {
	if stmt == nil {
		return nil
	}
	var redirs []Redirect
	var extraNodes []Node
	hasHereInput := false
	for _, r := range stmt.Redirs {
		if r.Op == syntax.WordHdoc || r.Op == syntax.Hdoc || r.Op == syntax.DashHdoc {
			hasHereInput = true
		}
		if r.Word != nil {
			ra, nested := a.resolveWord(r.Word, depth)
			redirs = append(redirs, Redirect{Op: r.Op.String(), Target: ra.text})
			extraNodes = append(extraNodes, nested...)
		}
		if r.Hdoc != nil {
			_, nested := a.resolveWord(r.Hdoc, depth)
			extraNodes = append(extraNodes, nested...)
		}
	}

	var cmdNodes []Node
	if stmt.Cmd != nil {
		cmdNodes = a.walkCmd(stmt.Cmd, depth, redirs, hasHereInput)
	} else if len(redirs) > 0 {
		cmdNodes = []Node{Simple{Redirects: redirs}}
	}
	return append(extraNodes, cmdNodes...)
}

func (a *analyzer) walkCmd(cmd syntax.Command, depth int, redirs []Redirect, hasHereInput bool) []Node {
	if !a.countNode() {
		return nil
	}
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		return a.walkCallExpr(c, depth, redirs, hasHereInput)
	case *syntax.BinaryCmd:
		return a.walkBinaryCmd(c, depth)
	case *syntax.Subshell:
		body := a.walkStmtList(c.Stmts, depth)
		return []Node{Subshell{Body: body}}
	case *syntax.Block:
		body := a.walkStmtList(c.Stmts, depth)
		return []Node{Subshell{Body: body}}
	case *syntax.TimeClause:
		return a.walkStmt(c.Stmt, depth)
	case *syntax.IfClause:
		var out []Node
		for cur := c; cur != nil; cur = cur.Else {
			out = append(out, a.walkStmtList(cur.Cond, depth)...)
			out = append(out, a.walkStmtList(cur.Then, depth)...)
		}
		return out
	case *syntax.WhileClause:
		out := a.walkStmtList(c.Cond, depth)
		return append(out, a.walkStmtList(c.Do, depth)...)
	case *syntax.ForClause:
		var out []Node
		if c.Select {
			a.markUnknown("unsupported select loop")
		}
		switch lp := c.Loop.(type) {
		case *syntax.WordIter:
			for _, w := range lp.Items {
				_, nested := a.resolveWord(w, depth)
				out = append(out, nested...)
			}
		case *syntax.CStyleLoop:
			out = append(out, a.walkArithmExpr(lp.Init, depth)...)
			out = append(out, a.walkArithmExpr(lp.Cond, depth)...)
			out = append(out, a.walkArithmExpr(lp.Post, depth)...)
		}
		return append(out, a.walkStmtList(c.Do, depth)...)
	case *syntax.CaseClause:
		var out []Node
		if c.Word != nil {
			_, nested := a.resolveWord(c.Word, depth)
			out = append(out, nested...)
		}
		for _, it := range c.Items {
			for _, pat := range it.Patterns {
				_, nested := a.resolveWord(pat, depth)
				out = append(out, nested...)
			}
			out = append(out, a.walkStmtList(it.Stmts, depth)...)
		}
		return out
	case *syntax.CoprocClause:
		var out []Node
		if c.Name != nil {
			_, nested := a.resolveWord(c.Name, depth)
			out = append(out, nested...)
		}
		return append(out, a.walkStmt(c.Stmt, depth)...)
	case *syntax.FuncDecl:
		return a.walkStmt(c.Body, depth)
	case *syntax.DeclClause:
		var out []Node
		for _, assign := range c.Args {
			_, _, nakedStatic, nested := a.walkAssign(assign, depth)
			out = append(out, nested...)
			if assign.Naked && assign.Name == nil && !nakedStatic {
				a.markUnknown("dynamic declaration argument")
			}
		}
		return out
	case *syntax.ArithmCmd:
		return a.walkArithmExpr(c.X, depth)
	case *syntax.TestClause:
		return a.walkTestExpr(c.X, depth)
	case *syntax.LetClause:
		var out []Node
		for _, expr := range c.Exprs {
			out = append(out, a.walkArithmExpr(expr, depth)...)
		}
		return out
	default:
		a.markUnknown(fmt.Sprintf("unsupported command node %T", cmd))
		return nil
	}
}

func (a *analyzer) walkBinaryCmd(bc *syntax.BinaryCmd, depth int) []Node {
	if bc.Op == syntax.Pipe || bc.Op == syntax.PipeAll {
		stages := collectPipelineStages(bc)
		var stageNodes []Node
		sawDecode := false
		pipeUnknown := false
		pipeReason := ""
		for _, st := range stages {
			nodes := a.walkStmt(st, depth)
			for _, n := range nodes {
				if s, ok := n.(Simple); ok {
					if s.hasDecode {
						sawDecode = true
					}
					if isShellInterpreter(s.Bin) && !hasInlineScriptFlag(s.Argv) {
						pipeUnknown = true
						if sawDecode {
							pipeReason = "decoded payload piped into shell"
						} else {
							pipeReason = "piping stdin into shell interpreter"
						}
						a.markUnknown(pipeReason)
					}
				}
			}
			stageNodes = append(stageNodes, nodes...)
		}
		return []Node{Pipeline{Stages: stageNodes, Unknown: pipeUnknown, Reason: pipeReason}}
	}

	left := a.walkStmt(bc.X, depth)
	right := a.walkStmt(bc.Y, depth)
	items := make([]Node, 0, len(left)+len(right))
	items = append(items, left...)
	items = append(items, right...)
	return []Node{List{Op: bc.Op.String(), Items: items}}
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

type resolvedArg struct {
	text         string
	static       bool
	hasProcSubst bool
}

func (a *analyzer) walkAssign(assign *syntax.Assign, depth int) (envEntry string, hasValue, valueStatic bool, nodes []Node) {
	if assign == nil {
		return "", false, true, nil
	}
	valueStatic = true
	if assign.Index != nil {
		nodes = append(nodes, a.walkArithmExpr(assign.Index, depth)...)
	}
	name := ""
	if assign.Name != nil {
		name = assign.Name.Value
	}
	if assign.Value != nil {
		ra, nested := a.resolveWord(assign.Value, depth)
		nodes = append(nodes, nested...)
		envEntry = name + "=" + ra.text
		hasValue = true
		valueStatic = ra.static
	}
	if assign.Array != nil {
		for _, elem := range assign.Array.Elems {
			if elem.Index != nil {
				nodes = append(nodes, a.walkArithmExpr(elem.Index, depth)...)
			}
			if elem.Value != nil {
				_, nested := a.resolveWord(elem.Value, depth)
				nodes = append(nodes, nested...)
			}
		}
	}
	return envEntry, hasValue, valueStatic, nodes
}

func (a *analyzer) walkCallExpr(call *syntax.CallExpr, depth int, redirs []Redirect, hasHereString bool) []Node {
	var envList []string
	var preNodes []Node
	for _, assign := range call.Assigns {
		envEntry, hasVal, _, nested := a.walkAssign(assign, depth)
		preNodes = append(preNodes, nested...)
		if hasVal {
			envList = append(envList, envEntry)
		}
	}
	if len(call.Args) == 0 {
		return preNodes
	}

	resolved := make([]resolvedArg, 0, len(call.Args))
	argv := make([]string, 0, len(call.Args))
	var argSubst []Node
	for _, w := range call.Args {
		ra, nested := a.resolveWord(w, depth)
		resolved = append(resolved, ra)
		argv = append(argv, ra.text)
		argSubst = append(argSubst, nested...)
	}

	if !resolved[0].static {
		a.markUnknown("dynamic command name")
	}

	node := a.buildSimple(resolved, argv, envList, redirs, hasHereString, !resolved[0].static, depth)
	out := make([]Node, 0, len(preNodes)+len(argSubst)+1)
	out = append(out, preNodes...)
	out = append(out, argSubst...)
	out = append(out, node)
	return out
}

func (a *analyzer) buildSimple(resolved []resolvedArg, argv, env []string, redirs []Redirect, hasHereString, dynCmd bool, depth int) Simple {
	bin := ""
	if len(argv) > 0 && argv[0] != "" {
		bin = path.Base(argv[0])
	}

	s := Simple{
		Argv:      argv,
		Bin:       bin,
		Env:       env,
		Redirects: redirs,
		Unknown:   dynCmd,
		hasDecode: isDecodeTool(bin, argv),
	}
	if dynCmd {
		s.Reason = "dynamic command name"
	}
	if bin == "git" {
		s.Subcmd, s.Flags = extractGitSubcmdAndFlags(argv)
	}

	if bin == "eval" {
		s.Unknown = true
		s.Reason = "eval executes dynamic shell input"
		a.markUnknown(s.Reason)
	}
	if (bin == "source" || bin == ".") && (len(resolved) < 2 || !resolved[1].static) {
		s.Unknown = true
		s.Reason = "source of non-fixed path"
		a.markUnknown(s.Reason)
	}
	if hasHereString && (isShellInterpreter(bin) || isInlineInterpreter(bin)) {
		s.Unknown = true
		s.Reason = "here-string into interpreter"
		a.markUnknown(s.Reason)
	}
	if isInlineInterpreter(bin) {
		if code, ok := extractInlineCode(bin, argv); ok {
			s.InlineCode = true
			s.Code = code
		}
	}

	s.Children = a.unwrapCommand(bin, resolved, argv, depth, hasHereString, &s)
	return s
}

func (a *analyzer) unwrapCommand(bin string, resolved []resolvedArg, argv []string, depth int, hasHereString bool, parent *Simple) []Node {
	if len(argv) <= 1 {
		return nil
	}
	switch {
	case isShellInterpreter(bin):
		for _, ra := range resolved {
			if ra.hasProcSubst {
				parent.Unknown = true
				parent.Reason = "process substitution into interpreter"
				a.markUnknown(parent.Reason)
			}
		}
		return a.unwrapShellFlagC(resolved, argv, depth, parent)
	case bin == "sudo":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], map[string]bool{
			"-u": true, "-g": true, "-C": true, "-D": true, "-R": true, "-T": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true,
		}), resolved, argv, depth, hasHereString)
	case bin == "doas":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], map[string]bool{"-u": true, "-C": true}), resolved, argv, depth, hasHereString)
	case bin == "env":
		return a.unwrapEnv(resolved, argv, depth, hasHereString)
	case bin == "nohup":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], nil), resolved, argv, depth, hasHereString)
	case bin == "time":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], map[string]bool{"-o": true, "-f": true}), resolved, argv, depth, hasHereString)
	case bin == "timeout":
		idx := skipFlagsWithValues(argv[1:], map[string]bool{"-k": true, "-s": true, "--kill-after": true, "--signal": true})
		if idx < len(argv) {
			idx++ // skip duration positional arg
		}
		return a.unwrapSlice(idx, resolved, argv, depth, hasHereString)
	case bin == "nice":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], map[string]bool{"-n": true, "--adjustment": true}), resolved, argv, depth, hasHereString)
	case bin == "ionice":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], map[string]bool{"-c": true, "-n": true, "-p": true, "-P": true, "-u": true}), resolved, argv, depth, hasHereString)
	case bin == "watch":
		idx := skipFlagsWithValues(argv[1:], map[string]bool{"-n": true, "-d": true, "--interval": true, "--differences": true})
		return a.unwrapSlice(idx, resolved, argv, depth, hasHereString)
	case bin == "xargs":
		return a.unwrapSlice(skipFlagsWithValues(argv[1:], map[string]bool{
			"-I": true, "-J": true, "-L": true, "-l": true, "-n": true, "-P": true, "-s": true, "-E": true, "-e": true, "-d": true, "-a": true, "-R": true,
		}), resolved, argv, depth, hasHereString)
	case bin == "find":
		return a.unwrapFindExec(resolved, argv, depth)
	default:
		return nil
	}
}

func (a *analyzer) unwrapShellFlagC(resolved []resolvedArg, argv []string, depth int, parent *Simple) []Node {
	args := argv[1:]
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if hasShortFlagC(args[i]) && i+1 < len(args) {
			script := resolved[1+i+1]
			if !script.static {
				parent.Unknown = true
				parent.Reason = "dynamic shell -c string"
				a.markUnknown(parent.Reason)
				return nil
			}
			return a.parseInto(script.text, depth+1)
		}
	}
	return nil
}

func (a *analyzer) unwrapEnv(resolved []resolvedArg, argv []string, depth int, hasHereString bool) []Node {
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
				a.markUnknown("dynamic env -S argument")
				return nil
			}
			return a.parseInto(splitArg.text, depth+1)
		}
		if valueFlags[arg] && i+1 < len(args) {
			i += 2
			continue
		}
		if strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") {
			i++
			continue
		}
		break
	}
	return a.unwrapSlice(1+i, resolved, argv, depth, hasHereString)
}

func (a *analyzer) unwrapFindExec(resolved []resolvedArg, argv []string, depth int) []Node {
	var out []Node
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
			if depth+1 > maxParseDepth {
				a.markUnknown("wrapper recursion depth limit (8) exceeded")
				return out
			}
			subRes := resolved[start:end]
			subArgv := argv[start:end]
			out = append(out, a.buildSimple(subRes, subArgv, nil, nil, false, !subRes[0].static, depth+1))
		}
		i = end
	}
	return out
}

func (a *analyzer) unwrapSlice(startIdx int, resolved []resolvedArg, argv []string, depth int, hasHereString bool) []Node {
	if startIdx <= 0 || startIdx >= len(argv) {
		return nil
	}
	if depth+1 > maxParseDepth {
		a.markUnknown("wrapper recursion depth limit (8) exceeded")
		return nil
	}
	subRes := resolved[startIdx:]
	subArgv := argv[startIdx:]
	if !subRes[0].static {
		a.markUnknown("dynamic wrapped command name")
	}
	return []Node{a.buildSimple(subRes, subArgv, nil, nil, hasHereString, !subRes[0].static, depth+1)}
}

func skipFlagsWithValues(args []string, valueFlags map[string]bool) int {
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
		if valueFlags != nil && valueFlags[arg] && i+1 < len(args) {
			i += 2
			continue
		}
		i++
	}
	return 1 + i
}

func (a *analyzer) resolveWord(w *syntax.Word, depth int) (resolvedArg, []Node) {
	if w == nil {
		return resolvedArg{static: true}, nil
	}
	var b strings.Builder
	static := true
	hasProcSubst := false
	var nested []Node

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
				nested = append(nested, a.walkStmtList(p.Stmts, depth+1)...)
			case *syntax.ProcSubst:
				static = false
				hasProcSubst = true
				nested = append(nested, a.walkStmtList(p.Stmts, depth+1)...)
			case *syntax.ExtGlob:
				static = false
				a.markUnknown("extended glob pattern in command")
			case *syntax.ArithmExp:
				static = false
				nested = append(nested, a.walkArithmExpr(p.X, depth)...)
			case *syntax.ParamExp:
				static = false
				nested = append(nested, a.walkParamExp(p, depth)...)
			default:
				static = false
				a.markUnknown(fmt.Sprintf("unsupported word part %T", part))
			}
		}
	}
	walkParts(w.Parts)

	for _, n := range nested {
		if s, ok := n.(Simple); ok && s.hasDecode {
			a.markUnknown("decoded command substitution")
		}
	}
	return resolvedArg{text: b.String(), static: static, hasProcSubst: hasProcSubst}, nested
}

func (a *analyzer) walkParamExp(p *syntax.ParamExp, depth int) []Node {
	if p == nil || !a.countNode() {
		return nil
	}
	var nodes []Node
	if p.NestedParam != nil {
		_, n := a.resolveWord(&syntax.Word{Parts: []syntax.WordPart{p.NestedParam}}, depth)
		nodes = append(nodes, n...)
	}
	if p.Index != nil {
		nodes = append(nodes, a.walkArithmExpr(p.Index, depth)...)
	}
	if p.Slice != nil {
		nodes = append(nodes, a.walkArithmExpr(p.Slice.Offset, depth)...)
		nodes = append(nodes, a.walkArithmExpr(p.Slice.Length, depth)...)
	}
	if p.Repl != nil {
		if p.Repl.Orig != nil {
			_, n := a.resolveWord(p.Repl.Orig, depth)
			nodes = append(nodes, n...)
		}
		if p.Repl.With != nil {
			_, n := a.resolveWord(p.Repl.With, depth)
			nodes = append(nodes, n...)
		}
	}
	if p.Exp != nil && p.Exp.Word != nil {
		_, n := a.resolveWord(p.Exp.Word, depth)
		nodes = append(nodes, n...)
	}
	return nodes
}

func (a *analyzer) walkArithmExpr(expr syntax.ArithmExpr, depth int) []Node {
	if expr == nil || !a.countNode() {
		return nil
	}
	switch e := expr.(type) {
	case *syntax.BinaryArithm:
		out := a.walkArithmExpr(e.X, depth)
		return append(out, a.walkArithmExpr(e.Y, depth)...)
	case *syntax.UnaryArithm:
		return a.walkArithmExpr(e.X, depth)
	case *syntax.ParenArithm:
		return a.walkArithmExpr(e.X, depth)
	case *syntax.FlagsArithm:
		return a.walkArithmExpr(e.X, depth)
	case *syntax.Word:
		_, nested := a.resolveWord(e, depth)
		return nested
	default:
		a.markUnknown(fmt.Sprintf("unsupported arithmetic expression %T", expr))
		return nil
	}
}

func (a *analyzer) walkTestExpr(expr syntax.TestExpr, depth int) []Node {
	if expr == nil || !a.countNode() {
		return nil
	}
	switch e := expr.(type) {
	case *syntax.BinaryTest:
		out := a.walkTestExpr(e.X, depth)
		return append(out, a.walkTestExpr(e.Y, depth)...)
	case *syntax.UnaryTest:
		return a.walkTestExpr(e.X, depth)
	case *syntax.ParenTest:
		return a.walkTestExpr(e.X, depth)
	case *syntax.Word:
		_, nested := a.resolveWord(e, depth)
		return nested
	default:
		a.markUnknown(fmt.Sprintf("unsupported test expression %T", expr))
		return nil
	}
}

func extractGitSubcmdAndFlags(argv []string) (string, []string) {
	globalVal := map[string]bool{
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
		if globalVal[arg] && i+1 < len(argv) {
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

func isShellInterpreter(bin string) bool {
	switch bin {
	case "sh", "bash", "zsh", "dash", "ksh":
		return true
	default:
		return false
	}
}

func isInlineInterpreter(bin string) bool {
	switch bin {
	case "python", "python3", "node", "perl", "ruby":
		return true
	default:
		return false
	}
}

func extractInlineCode(bin string, argv []string) (string, bool) {
	flag := "-e"
	if bin == "python" || bin == "python3" {
		flag = "-c"
	}
	for i := 1; i < len(argv)-1; i++ {
		if argv[i] == flag {
			return argv[i+1], true
		}
	}
	return "", false
}

func isDecodeTool(bin string, argv []string) bool {
	if bin == "base64" {
		for _, a := range argv[1:] {
			if a == "-d" || a == "-D" || a == "--decode" {
				return true
			}
		}
	}
	if bin == "xxd" {
		for _, a := range argv[1:] {
			if a == "-r" {
				return true
			}
		}
	}
	return false
}
