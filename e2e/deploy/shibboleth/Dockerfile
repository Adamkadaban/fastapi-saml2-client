# InCommon's Shibboleth IdP with its default security settings, plus new keys and test users.
FROM alpine:3 AS setup
ARG SHIBBOLETH_HOST APP_HOST TEST_PASSWORD
RUN apk add --no-cache openssl
WORKDIR /out
COPY . /in
RUN set -eu; \
    for use in signing encryption; do \
        openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=$SHIBBOLETH_HOST" \
            -keyout "idp-$use.key" -out "idp-$use.crt" 2>/dev/null; \
    done; \
    chmod 644 ./*.key; \
    for user in albert alberta; do \
        echo "$user:$(openssl passwd -apr1 "$TEST_PASSWORD")"; \
    done > users.htpasswd; \
    certificate="$(sed '/-----/d' idp-signing.crt | tr -d '\n')"; \
    for file in idp-metadata.xml metadata-providers.xml; do \
        sed -e "s|@IDP@|$SHIBBOLETH_HOST|g" -e "s|@APP@|$APP_HOST|g" -e "s|@CERT@|$certificate|g" \
            "/in/$file" > "$file"; \
    done

FROM i2incommon/shib-idp:5.3.0_20261202_rocky10_multiarch
ARG SHIBBOLETH_HOST
ENV JAVA_OPTS=-Xmx900m
WORKDIR /opt/shibboleth-idp
COPY --from=setup /out/*.key /out/*.crt /out/users.htpasswd credentials/
COPY --from=setup /out/idp-metadata.xml metadata/
COPY --from=setup /out/metadata-providers.xml conf/
COPY attribute-resolver.xml attribute-filter.xml conf/
RUN sed -i \
        -e "s|^idp.entityID=.*|idp.entityID=https://$SHIBBOLETH_HOST/idp/shibboleth|" \
        -e "s|^idp.scope=.*|idp.scope=example.edu|" conf/idp.properties \
    && sed -i \
        -e 's|<ref bean="shibboleth.LDAPValidator" />||' \
        -e 's|<!-- \(<bean parent="shibboleth.HTPasswdValidator".*\)demo.htpasswd\(.*\) -->|\1users.htpasswd\2|' \
        conf/authn/password-authn-config.xml \
    && grep -q 'users.htpasswd' conf/authn/password-authn-config.xml
WORKDIR /
