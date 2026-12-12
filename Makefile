.PHONY: test demo init

test:
	python3 -m unittest discover -s tests -v

demo:
	REDLOOP_HOME="$$PWD/.tmp/home" python3 -m redloop run \
		--scope scopes/example.scope.json \
		--task "Run the offline demo" \
		--provider mock --script demo/mock_script.json --yes

init:
	python3 -m redloop init .
