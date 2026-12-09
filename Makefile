# Works with BSD make and GNU make. Needs Go 1.22 or later.
#
#   make                  build ./ghostircd
#   make test             run the tests
#   make install          install to $(PREFIX)/bin (default /usr/local)
#   make VERSION=1.0.0    build with a version number

VERSION ?= dev
PREFIX ?= /usr/local
GO ?= go
LDFLAGS = -s -w -X github.com/lindb88/GhostIRCd/internal/version.Version=$(VERSION)

all: ghostircd

ghostircd:
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o ghostircd ./cmd/ghostircd

test:
	$(GO) vet ./...
	$(GO) test ./...

install: ghostircd
	install -d $(DESTDIR)$(PREFIX)/bin
	install -m 755 ghostircd $(DESTDIR)$(PREFIX)/bin/ghostircd

clean:
	rm -f ghostircd

.PHONY: all ghostircd test install clean
