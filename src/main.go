package main

import (
	"context"
	"fmt"
	"os"

	"github.com/webappsgo/caslink/src/app"
	"github.com/webappsgo/caslink/src/config"
)

func main() {
	cfg, err := config.LoadCLI(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading process configuration: %v\n", err)
		os.Exit(2)
	}
	cfg.Version = Version
	cfg.CommitID = CommitID
	cfg.BuildEpoch = BuildEpoch
	cfg.OfficialSite = OfficialSite
	if err := app.Run(context.Background(), cfg); err != nil {
		fmt.Fprintf(os.Stderr, "Caslink: %v\n", err)
		os.Exit(app.ExitCode(err))
	}
}
