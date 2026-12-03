package tunnel

import (
	"fmt"
	"io"
	"net"
	"os"
	"testing"
)

// standIn is the first argument that turns the test binary into a stand-in for
// ssh. The tests dial with the test binary itself as the ssh program, so each
// connection runs a real process over real pipes, exactly as ssh would, with no
// ssh server and nothing else to install.
const standIn = "-cash-standin-ssh"

// refusedJump is a jump host the stand-in fails to reach, the way ssh does when
// the jump host refuses the connection.
const refusedJump = "refused.example.org"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == standIn {
		os.Exit(runStandIn(os.Args[2:]))
	}
	os.Exit(m.Run())
}

// runStandIn behaves as "ssh -W target -- destination": it connects to target
// and copies between it and its own stdin and stdout, exiting when either side
// closes. Every other argument is ignored, since the tests check those through
// args directly.
func runStandIn(args []string) int {
	var target string
	for i, a := range args {
		if a == "-W" && i+1 < len(args) {
			target = args[i+1]
		}
	}
	dest := args[len(args)-1]
	if dest == refusedJump {
		fmt.Fprintf(os.Stderr, "ssh: connect to host %s port 22: Connection refused\n", dest)
		return 255
	}

	c, err := net.Dial("tcp", target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "channel 0: open failed: connect failed: %v\n", err)
		return 255
	}
	go func() {
		_, _ = io.Copy(c, os.Stdin)
		_ = c.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(os.Stdout, c)
	return 0
}
