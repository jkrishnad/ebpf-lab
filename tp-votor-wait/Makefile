# Works from the Mac terminal (goes into the Lima VM) and from inside the VM (runs directly).
# Usage: make build | make run | make check | make fmt | make clean
VM    := ebpf-dev
REPO  := $(CURDIR)

# limactl exists only on the Mac; inside the VM we are already where cargo lives
ifneq ($(shell command -v limactl),)
LIMA  := limactl shell --workdir $(REPO) $(VM) -- bash -lc
else
LIMA  := bash -lc
endif

.PHONY: build run check fmt clean

build:
	$(LIMA) "cargo build --release"

run: build
	$(LIMA) "cargo run --release --config 'target.\"cfg(all())\".runner=\"sudo -E\"'"

check:
	$(LIMA) "cargo check"

# rustfmt.toml uses unstable options (import grouping), so format with nightly
fmt:
	$(LIMA) "cargo +nightly fmt --all"

clean:
	$(LIMA) "cargo clean"
