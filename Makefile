BIN  := mdnsb
JSON ?= services.json
WAIT ?= 5s
ARGS ?=

.PHONY: build run json test clean

build: ## build the binary
	go build -o $(BIN) .

run: build ## build, then start the TUI (ARGS="-g type" to pass flags)
	./$(BIN) $(ARGS)

json: build ## browse for WAIT, write results to JSON (make json JSON=out.json WAIT=10s)
	./$(BIN) -json -wait $(WAIT) $(ARGS) > $(JSON)
	@echo "wrote $(JSON)"

test: ## vet and run the tests
	go vet ./...
	go test ./...

clean: ## remove the binary and JSON output
	rm -f $(BIN) $(JSON)
