# То же, что scripts/build-image.sh, для тех, у кого Docker. Перед сборкой проверьте подпись базового образа:
#   cosign verify <BASE_IMAGE> --certificate-identity https://github.com/BerriAI/project-releaser/.github/workflows/release.yml@refs/heads/main \
#     --certificate-oidc-issuer https://token.actions.githubusercontent.com
# LiteLLM v1.111.0
FROM ghcr.io/berriai/litellm@sha256:ce00096d012719d58c52cecfa373f7c6256dd1b0ff08f6fa607e10e9628f1f46
COPY netgw /app/netgw
ENV PYTHONPATH=/app NETGW_CONFIG=/etc/netgw/gateway.yaml
CMD ["python", "-m", "netgw", "egress"]
