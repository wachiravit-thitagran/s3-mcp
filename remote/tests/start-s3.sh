#!/usr/bin/env bash
set -euo pipefail

# Two independent disposable S3 backends for cross-account isolation tests.
# All credentials below are synthetic CI fixtures, never user secrets.
provider="${1:?usage: start-s3.sh minio|seaweedfs}"
case "$provider" in
  minio|seaweedfs) ;;
  *) echo "Unsupported E2E backend: $provider" >&2; exit 2 ;;
esac

for index in a b; do
  if [[ "$index" == "a" ]]; then
    port=19000
  else
    port=19001
  fi
  access="mcp-e2e-user-${index}"
  secret="mcp-e2e-password-${index}-123456"
  name="mcp-e2e-${provider}-${index}"

  if [[ "$provider" == "minio" ]]; then
    docker run --detach --rm \
      --name "$name" \
      --publish "127.0.0.1:${port}:9000" \
      --env "MINIO_ROOT_USER=${access}" \
      --env "MINIO_ROOT_PASSWORD=${secret}" \
      minio/minio:RELEASE.2025-07-23T15-54-02Z \
      server /data --address ":9000"
  else
    # SeaweedFS native S3 credentials, without MCP-specific integrations.
    config_file="${RUNNER_TEMP:-/tmp}/mcp-e2e-s3-${index}.json"
    cat > "$config_file" <<JSON
{
  "identities": [
    {
      "name": "ci-${index}",
      "credentials": [{"accessKey": "${access}", "secretKey": "${secret}"}],
      "actions": ["Admin", "Read", "Write", "List", "Tagging", "ReadAcp", "WriteAcp"]
    }
  ]
}
JSON
    docker run --detach --rm \
      --name "$name" \
      --publish "127.0.0.1:${port}:8333" \
      --volume "${config_file}:/etc/seaweedfs/e2e-s3.json:ro" \
      chrislusf/seaweedfs:4.56 \
      server -s3 \
      -s3.port=8333 \
      -s3.config=/etc/seaweedfs/e2e-s3.json \
      -ip=127.0.0.1 -ip.bind=0.0.0.0 \
      -dir=/data
  fi
done

echo "Launched two isolated ${provider} S3 servers on localhost ports 19000/19001"
