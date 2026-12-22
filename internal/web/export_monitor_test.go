package web

import (
	"context"

	"github.com/max-zit/watchzit/internal/proto"
)

// AgentReportForTest takes a report of a device's agent.
func (s *Server) AgentReportForTest(ctx context.Context, deviceID int64, r *proto.Report) error {
	return s.agentReport(ctx, &agentConn{deviceID: deviceID}, r)
}
