// Command agent is the cnds agent of a DC pod.
//
//	agent install <path>   init container: copy this binary into the shared volume
//	agent run              container command: PID 1, supervises the agent that bootstraps and runs samba
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cloudnative-ds/cnds/internal/agent"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: agent install <path> | agent join | agent gmsa-keytab | agent run")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "install":
		if len(os.Args) != 3 {
			log.Fatal("usage: agent install <path>")
		}
		if err := agent.Install(os.Args[2]); err != nil {
			log.Fatal(err)
		}
	case "gmsa-keytab":
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		a := &agent.Agent{Runner: agent.ExecRunner{}, FS: agent.OSFS, Version: version}
		if err := a.GMSAKeytab(ctx); err != nil {
			log.Fatalf("cnds-agent gmsa-keytab: %v", err)
		}
	case "join":
		// Init-container mode: join the domain once, populate the dedicated keytab, then exit.
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		a := &agent.Agent{Runner: agent.ExecRunner{}, FS: agent.OSFS, Version: version}
		if err := a.JoinInit(ctx); err != nil {
			log.Fatalf("cnds-agent join: %v", err)
		}
	case "run":
		if len(os.Args) == 2 && os.Getpid() == 1 {
			self, err := os.Executable()
			if err != nil {
				log.Fatal(err)
			}
			os.Exit(agent.Init(self, []string{"run"}))
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		a := &agent.Agent{Runner: agent.ExecRunner{}, FS: agent.OSFS, Version: version}
		serve := a.Serve
		if agent.IsFileServer() {
			serve = a.ServeMember
		}
		log.Printf("cnds-agent %s (role=%s)", version, os.Getenv(agent.RoleEnv))
		if err := serve(ctx); err != nil && ctx.Err() == nil {
			log.Printf("cnds-agent: %v", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", os.Args[1])
		os.Exit(2)
	}
}
