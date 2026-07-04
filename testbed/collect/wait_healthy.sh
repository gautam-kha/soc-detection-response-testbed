#!/usr/bin/env bash
for i in $(seq 1 60); do
  if curl -ks https://localhost:9200 >/dev/null 2>&1 || curl -s http://localhost:9200 >/dev/null 2>&1; then
    echo "indexer up"; exit 0; fi
  sleep 5
done
echo "indexer not ready after 5 min (continuing)"; exit 1
