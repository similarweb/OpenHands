#!/bin/bash
# Setup script for local Kubernetes testing of OpenHands with Kubernetes sandbox service
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="${SCRIPT_DIR}/../.."
CLUSTER_NAME="openhands-test"
IMAGE_NAME="openhands-k8s-test"
IMAGE_TAG="dev"

echo "=== OpenHands Kubernetes Sandbox Local Test Setup ==="
echo ""

# Check prerequisites
command -v kind >/dev/null 2>&1 || { echo "Error: kind is not installed. Run: brew install kind"; exit 1; }
command -v kubectl >/dev/null 2>&1 || { echo "Error: kubectl is not installed."; exit 1; }
command -v docker >/dev/null 2>&1 || { echo "Error: docker is not installed."; exit 1; }

# Parse arguments
BUILD_IMAGE=0
SKIP_CLUSTER=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --build) BUILD_IMAGE=1; shift ;;
        --skip-cluster) SKIP_CLUSTER=1; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

# Build the image if requested
if [[ $BUILD_IMAGE -eq 1 ]]; then
    echo "Building OpenHands Docker image with Kubernetes sandbox service..."
    cd "${PROJECT_ROOT}"

    docker build \
        --build-arg OPENHANDS_BUILD_VERSION=k8s-test \
        -t "${IMAGE_NAME}:${IMAGE_TAG}" \
        -f containers/app/Dockerfile \
        .

    cd "${SCRIPT_DIR}"
    echo "Image built: ${IMAGE_NAME}:${IMAGE_TAG}"
fi

if [[ $SKIP_CLUSTER -eq 0 ]]; then
    # Check if cluster already exists
    if kind get clusters 2>/dev/null | grep -q "^${CLUSTER_NAME}$"; then
        echo "Cluster '${CLUSTER_NAME}' already exists."
        read -p "Delete and recreate? [y/N] " -n 1 -r
        echo
        if [[ $REPLY =~ ^[Yy]$ ]]; then
            echo "Deleting existing cluster..."
            kind delete cluster --name "${CLUSTER_NAME}"
        else
            echo "Using existing cluster."
        fi
    fi

    # Create cluster if it doesn't exist
    if ! kind get clusters 2>/dev/null | grep -q "^${CLUSTER_NAME}$"; then
        echo ""
        echo "Creating kind cluster '${CLUSTER_NAME}'..."
        kind create cluster --config "${SCRIPT_DIR}/cluster.yaml"
    fi
fi

# Switch to the cluster context
kubectl config use-context "kind-${CLUSTER_NAME}"

# Load the custom image into kind if it was built
if [[ $BUILD_IMAGE -eq 1 ]]; then
    echo ""
    echo "Loading image into kind cluster..."
    kind load docker-image "${IMAGE_NAME}:${IMAGE_TAG}" --name "${CLUSTER_NAME}"
fi

echo ""
echo "Installing NGINX Ingress Controller..."
kubectl apply -f https://raw.githubusercontent.com/kubernetes/ingress-nginx/main/deploy/static/provider/kind/deploy.yaml

echo ""
echo "Waiting for Ingress Controller to be ready..."
kubectl wait --namespace ingress-nginx \
  --for=condition=ready pod \
  --selector=app.kubernetes.io/component=controller \
  --timeout=180s

# Update the deployment to use the custom image if built
if [[ $BUILD_IMAGE -eq 1 ]]; then
    echo ""
    echo "Updating deployment to use custom image..."
    # Create a temporary modified manifest
    sed "s|image: ghcr.io/openhands/openhands:latest|image: ${IMAGE_NAME}:${IMAGE_TAG}|g" \
        "${SCRIPT_DIR}/openhands.yaml" > "${SCRIPT_DIR}/openhands-custom.yaml"
    # Also change imagePullPolicy to Never for local images
    sed -i.bak 's|imagePullPolicy: Always|imagePullPolicy: Never|g' "${SCRIPT_DIR}/openhands-custom.yaml"
    rm -f "${SCRIPT_DIR}/openhands-custom.yaml.bak"
    kubectl apply -f "${SCRIPT_DIR}/openhands-custom.yaml"
else
    echo ""
    echo "Deploying OpenHands with Kubernetes sandbox service..."
    kubectl apply -f "${SCRIPT_DIR}/openhands.yaml"
fi

echo ""
echo "Waiting for OpenHands deployment to be ready..."
kubectl wait --namespace openhands \
  --for=condition=available deployment/openhands \
  --timeout=300s || {
    echo "Warning: Deployment not ready yet."
    echo "Check logs with: kubectl logs -n openhands -l app=openhands -f"
    echo ""
    echo "Common issues:"
    echo "  - If using --build, ensure the image built successfully"
    echo "  - Check for missing LLM_API_KEY secret"
}

echo ""
echo "=== Setup Complete ==="
echo ""
echo "OpenHands UI: http://openhands.127.0.0.1.nip.io:8080"
echo ""
echo "Useful commands:"
echo "  - View logs: kubectl logs -n openhands -l app=openhands -f"
echo "  - List sandbox pods: kubectl get pods -n openhands -l app=openhands-sandbox"
echo "  - Check ingresses: kubectl get ingress -n openhands"
echo "  - Port forward (alternative): kubectl port-forward -n openhands svc/openhands 3000:80"
echo "  - Describe pod: kubectl describe pod -n openhands -l app=openhands"
echo ""
echo "To delete the cluster: kind delete cluster --name ${CLUSTER_NAME}"
