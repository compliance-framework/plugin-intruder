// Command emulator serves the emulator of plugin-intruder.
package main

import (
	"github.com/compliance-framework/ccf-plugin-harness/kit"

	emulator "github.com/compliance-framework/plugin-intruder/emulator"
)

func main() { kit.Main(emulator.Contract, emulator.Register) }
