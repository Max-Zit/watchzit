package web

import (
	"context"

	"github.com/max-zit/watchzit/internal/poller"
	"github.com/max-zit/watchzit/internal/proto"
	"github.com/max-zit/watchzit/internal/store"
)

// AgentReportForTest takes a report of a device's agent.
func (s *Server) AgentReportForTest(ctx context.Context, deviceID int64, r *proto.Report) error {
	return s.agentReport(ctx, &agentConn{deviceID: deviceID}, r)
}

// CollectorResultsForTest takes results of a remote collector.
func (s *Server) CollectorResultsForTest(ctx context.Context, collector int64, rr *poller.RemoteResults) error {
	_, allowed, err := s.collectorConfig(ctx, collector)
	if err != nil {
		return err
	}
	c := &agentConn{deviceID: collector}
	c.coll.allowed = allowed
	return s.collectorResults(ctx, c, rr)
}

// CollectorResultsSeen is CollectorResultsForTest with the changes the
// alerts hear of.
func (s *Server) CollectorResultsSeen(ctx context.Context, collector int64, rr *poller.RemoteResults, seen func([]store.StatusChange)) error {
	old := s.poller.OnChange
	defer func() { s.poller.OnChange = old }()
	s.poller.OnChange = seen
	return s.CollectorResultsForTest(ctx, collector, rr)
}
