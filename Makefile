.PHONY: build test install start stop uninstall

OS := $(shell uname -s)
PLIST := $(HOME)/Library/LaunchAgents/com.datasource-proxy.plist
UNIT := $(HOME)/.config/systemd/user/datasource-proxy.service

build:
	go build -o bin/dsp ./cmd/dsp

test:
	go vet ./... && go test ./...

# install copies the binary and registers the service; start enables and starts it.
install: build
	install -d $(HOME)/.local/bin
	install -m 755 bin/dsp $(HOME)/.local/bin/dsp
ifeq ($(OS),Darwin)
	install -d $(HOME)/Library/LaunchAgents $(HOME)/Library/Logs
	sed 's|__HOME__|$(HOME)|g' deploy/com.datasource-proxy.plist > $(PLIST)
else
	install -d $(HOME)/.config/systemd/user
	install -m 644 deploy/datasource-proxy.service $(UNIT)
	systemctl --user daemon-reload
endif

start:
ifeq ($(OS),Darwin)
	launchctl bootstrap gui/$$(id -u) $(PLIST)
else
	systemctl --user enable --now datasource-proxy
endif

stop:
ifeq ($(OS),Darwin)
	launchctl bootout gui/$$(id -u)/com.datasource-proxy
else
	systemctl --user disable --now datasource-proxy
endif

uninstall: stop
	rm -f $(HOME)/.local/bin/dsp $(PLIST) $(UNIT)
