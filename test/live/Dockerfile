# Test image: the pinned OpenBao with the built plugin and the test config copied in.
ARG BAO_IMAGE
FROM ${BAO_IMAGE}
COPY --chown=openbao:openbao bao.hcl /openbao/config/bao.hcl
COPY --chown=openbao:openbao --chmod=0755 secp256k1 /openbao/plugins/secp256k1
