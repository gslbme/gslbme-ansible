.PHONY: test e2e lint sanity build clean
COLL := .build/ansible_collections/gslbme/dns

$(COLL):
	mkdir -p $(dir $(COLL))
	ln -sfn $(CURDIR) $(COLL)

test: $(COLL)
	PYTHONPATH=.build python3 -m pytest tests/unit -q -p no:cacheprovider

e2e:
	tests/e2e/run.sh

lint:
	yamllint .
	ansible-lint examples

sanity:
	cd ../../.. 2>/dev/null && cd ansible_collections/gslbme/dns && ansible-test sanity --python 3.12 || \
	  echo "run 'make sanity' from a checkout located at ansible_collections/gslbme/dns"

build:
	ansible-galaxy collection build --force

clean:
	rm -rf .build .pytest_cache *.tar.gz
