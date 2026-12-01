.PHONY: build test install
build:
	go build -o bin/dsp ./cmd/dsp
test:
	go vet ./... && go test ./...
install: build
	install -Dm755 bin/dsp $(HOME)/.local/bin/dsp
	install -Dm644 deploy/datasource-proxy.service $(HOME)/.config/systemd/user/datasource-proxy.service
	systemctl --user daemon-reload
