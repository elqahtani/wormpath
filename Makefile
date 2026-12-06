.PHONY: build test demo clean
build:
	go build -trimpath -o bin/wormpath ./cmd/wormpath
test:
	go vet ./... && go test ./...
demo: build
	./scripts/demo.sh
clean:
	rm -rf bin out
