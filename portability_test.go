package goabnf

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"math/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests pin results that must not depend on the width of int. They are
// only meaningful when the suite runs on both a 32-bit and a 64-bit platform.

// digest hashes the outputs of 256 seeds.
func digest(t *testing.T, gen func(seed int64) []byte) string {
	t.Helper()
	h := sha256.New()
	for seed := range int64(256) {
		out := gen(seed)
		// Prefix-free encoding, so that outputs can't be shifted unnoticed.
		_, _ = h.Write([]byte{byte(len(out) >> 16), byte(len(out) >> 8), byte(len(out))})
		_, _ = h.Write(out)
	}
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func Test_U_Portability_Seeds(t *testing.T) {
	t.Parallel()

	var tests = map[string]struct {
		Grammar  *Grammar
		Rulename string
		Expected string
	}{
		"alternation": {
			Grammar:  mustGrammar("a = 1*(\"a\" / \"b\" / \"c\")\r\n"),
			Rulename: "a",
			Expected: "1d526b271a795cda",
		},
		"num-val": {
			Grammar:  mustGrammar("a = 2*7%xE000-10FFFF [%x61-7A]\r\n"),
			Rulename: "a",
			Expected: "75539170b8ff5d52",
		},
		"abnf": {
			Grammar:  ABNF,
			Rulename: "rulelist",
			Expected: "ac2e589574348c90",
		},
	}

	for testname, tt := range tests {
		t.Run(testname, func(t *testing.T) {
			assert.Equal(t, tt.Expected, digest(t, func(seed int64) []byte {
				out, err := tt.Grammar.Generate(seed, tt.Rulename, WithRepMax(6), WithThreshold(64))
				require.NoError(t, err)
				return out
			}))
		})
	}
}

func Test_U_Portability_Tapes(t *testing.T) {
	t.Parallel()

	g := mustGrammar("a = 1*(\"a\" / \"b\" / \"c\") *3%xE000-10FFFF\r\n")
	tg, err := g.TransitionGraph("a", WithDeflateRules(true))
	require.NoError(t, err)

	compact, err := NewGenerator(tg)
	require.NoError(t, err)

	stable, err := NewGenerator(tg, WithStableAddressing())
	require.NoError(t, err)

	ast, err := NewASTGenerator(g, "a")
	require.NoError(t, err)

	// The bound addresses its repetitions on 4 bytes of tape.
	wide, err := NewASTGenerator(mustGrammar("a = *2147483647\"x\"\r\n"), "a", WithMaxLen(8))
	require.NoError(t, err)

	tape := func(seed int64) []byte {
		b := make([]byte, 64)
		rand.New(rand.NewSource(seed)).Read(b)
		return b
	}
	var tests = map[string]struct {
		Generate func(seed int64) []byte
		Expected string
	}{
		"graph":        {func(s int64) []byte { return compact.Generate(tape(s)) }, "80ce98274b3a7159"},
		"graph-stable": {func(s int64) []byte { return stable.Generate(tape(s)) }, "ff69c3d625c01b7c"},
		"graph-rand":   {func(s int64) []byte { return compact.GenerateRand(rand.New(rand.NewSource(s))) }, "08638243526da143"},
		"ast":          {func(s int64) []byte { return ast.Generate(tape(s)) }, "7c03a3975c66f27c"},
		"ast-rand":     {func(s int64) []byte { return ast.GenerateRand(rand.New(rand.NewSource(s))) }, "ec1629f54ce495f6"},
		"ast-wide":     {func(s int64) []byte { return wide.Generate(tape(s)) }, "097a654a65e6999a"},
	}

	for testname, tt := range tests {
		t.Run(testname, func(t *testing.T) {
			assert.Equal(t, tt.Expected, digest(t, tt.Generate))
		})
	}
}

// Every draw of a source lies in [0,n), up to the largest n.
func Test_U_Sources_Range(t *testing.T) {
	t.Parallel()

	for _, n := range []int64{0, 1, 2, 3, 256, 257, math.MaxInt32, math.MaxInt32 + 1, math.MaxInt64} {
		for _, b := range []byte{0x00, 0x7F, 0x80, 0xFF} {
			tape := []byte{b, b, b, b, b, b, b, b}
			for _, src := range []source{
				&tapeSource{tape: tape},
				&indexedSource{tape: tape},
				randSource{r: rand.New(rand.NewSource(int64(b)))},
			} {
				v := src.int64n(n)
				assert.GreaterOrEqualf(t, v, int64(0), "%T n=%d b=%x", src, n, b)
				assert.Lessf(t, v, max(n, 1), "%T n=%d b=%x", src, n, b)
			}
		}
	}
}

// Copying a 4-node element that many times takes 2^32 nodes with a 32-bit int,
// 2^64 with a 64-bit one: the product wraps around to 0.
func Test_U_MaxNodes_NoWraparound(t *testing.T) {
	t.Parallel()

	m := &tgmachine{
		options: &tgoptions{maxNodes: 1000},
		grammar: mustGrammar("a = \"a\" \"b\" \"c\" \"d\"\r\n"),
	}
	entries, _, err := m.altGraph(m.grammar.Rulemap["a"].Alternation)
	require.NoError(t, err)

	err = m.reserveClones(math.MaxInt/2+1, entries)
	var target *ErrMaxNodesExceeded
	require.ErrorAs(t, err, &target)
}

// The expensive branch costs 2^32, i.e. 0 on a 32-bit int: steering toward it
// would emit 4GiB rather than 3 bytes.
func Test_U_ASTGenerator_CostNoWraparound(t *testing.T) {
	t.Parallel()

	g := mustGrammar("a = 65536(65536\"x\") / \"yyy\"\r\n")
	ag, err := NewASTGenerator(g, "a", WithMaxDepth(0))
	require.NoError(t, err)

	concats := g.Rulemap["a"].Alternation.Concatenations
	require.Equal(t, astUnbounded, ag.costConcat(concats[0]))
	require.Equal(t, 1, ag.cheapestConcat(concats))
}

// Bounds over 32 bits keep their meaning through parsing, validation, printing,
// recognition and code generation.
func Test_U_Repetition_64BitBounds(t *testing.T) {
	t.Parallel()

	g := mustGrammar("a = 3000000000*5000000000\"x\"\r\n")
	rep := g.Rulemap["a"].Alternation.Concatenations[0].Repetitions[0]
	assert.Equal(t, int64(3000000000), rep.Min)
	assert.Equal(t, int64(5000000000), rep.Max)
	assert.Equal(t, "3000000000*5000000000\"x\"", rep.String())

	valid, err := g.IsValid("a", []byte("x"))
	require.NoError(t, err)
	assert.False(t, valid)

	src, err := GenerateGoParser(g, "a", "genp")
	require.NoError(t, err)
	assert.Contains(t, string(src), "crc >= 3000000000")
	assert.Contains(t, string(src), "crc < 5000000000")

	// Truncated to 32 bits, these bounds pass the threshold.
	for _, bounds := range []string{"*4294967298", "4294967298*", "2*4294967298"} {
		_, err = mustGrammar("a = " + bounds + "\"x\"\r\n").TransitionGraph("a")
		require.ErrorIsf(t, err, ErrRepetitionThreshold, "bounds %s", bounds)
	}

	_, err = ParseABNF([]byte("a = 5000000000*3000000000\"x\"\r\n"))
	var target *ErrSemanticRepetition
	require.ErrorAs(t, err, &target)
}
