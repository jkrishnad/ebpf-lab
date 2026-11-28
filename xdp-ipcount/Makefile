# Run everything inside the Lima VM from the Mac terminal.
# Usage: make build | make run [IFACE=eth0] | make check | make clean
VM    := ebpf-dev
REPO  := $(CURDIR)
IFACE ?= lo
LIMA  := limactl shell --workdir $(REPO) $(VM) -- bash -lc

.PHONY: build run check clean

build:
	$(LIMA) "cargo build --release"

run: build
	$(LIMA) "cargo run --release --config 'target.\"cfg(all())\".runner=\"sudo -E\"' -- --iface $(IFACE)"

check:
	$(LIMA) "cargo check"

clean:
	$(LIMA) "cargo clean"
