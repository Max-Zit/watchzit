//go:build race

package cfgbackup

// slower: the race detector makes this code many times slower.
const slower = 20
