package web

import (
	"strconv"
	"testing"
	"time"

	"github.com/max-zit/watchzit/internal/datasource"
)

// TestQueryCacheBounded: old answers go, and the kept ones take a limited
// amount of memory.
func TestQueryCacheBounded(t *testing.T) {
	var c queryCache
	now := time.Now()
	sum := func() (n int) {
		for k, v := range c.m {
			n += cacheSize(k, v)
		}
		return n
	}
	big := cachedQuery{ss: []datasource.Series{{Name: "a", T: make([]int64, 100000), V: make([]*float64, 100000)}}}
	for i := range 100 {
		big.at = now.Add(time.Duration(i) * time.Millisecond)
		c.put(strconv.Itoa(i), big)
		c.put(strconv.Itoa(i), big) // again: counted once
	}
	if c.size > maxCachedSize || c.size != sum() || len(c.m) < 10 {
		t.Fatalf("%d answers, %d bytes, counted %d", len(c.m), sum(), c.size)
	}
	if _, ok := c.get("99", now.Add(time.Second)); !ok {
		t.Error("the newest answer is gone")
	}
	if _, ok := c.get("0", now.Add(time.Second)); ok {
		t.Error("the oldest answer is still there")
	}
	c.put("new", cachedQuery{at: now.Add(time.Minute)})
	if len(c.m) != 1 || c.size != sum() {
		t.Errorf("%d answers after their time, %d bytes, counted %d", len(c.m), sum(), c.size)
	}
	for i := range 2 * maxCached {
		c.put("n"+strconv.Itoa(i), cachedQuery{at: now.Add(time.Minute)})
	}
	if len(c.m) > maxCached {
		t.Errorf("%d answers", len(c.m))
	}
	huge := cachedQuery{at: now.Add(time.Minute), ss: []datasource.Series{{T: make([]int64, 3<<20)}}}
	if c.put("huge", huge); c.size > maxCachedSize || c.size != sum() {
		t.Errorf("%d bytes, counted %d", sum(), c.size)
	}
	if c.forget(); c.size != 0 {
		t.Error("the size stays after forget")
	}
}
