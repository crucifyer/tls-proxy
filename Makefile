.PHONY: docker-build clean

docker-build:
	docker build -t tls-proxy-bridge .
	docker create --name temp-container tls-proxy-bridge
	docker cp temp-container:/usr/local/bin/tls-proxy ./tls-proxy
	docker rm temp-container
	@echo "Success! Static binary 'tls-proxy' is extracted to current directory."

clean:
	rm -f tls-proxy