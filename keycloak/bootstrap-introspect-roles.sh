#!/bin/sh
# Assign realm-management roles so oidc2-introspect can introspect other clients' tokens.
set -eu
export HOME=/tmp

KC_URL="${KC_URL:-http://keycloak:8080}"
KC_ADMIN_USER="${KC_ADMIN_USER:-admin}"
KC_ADMIN_PASSWORD="${KC_ADMIN_PASSWORD:-admin}"
KC_REALM="${KC_REALM:-oidc2}"
KCADM=/opt/keycloak/bin/kcadm.sh

echo "waiting for Keycloak at ${KC_URL}"
i=0
while [ "$i" -lt 90 ]; do
  if "$KCADM" config credentials --server "$KC_URL" --realm master --user "$KC_ADMIN_USER" --password "$KC_ADMIN_PASSWORD" >/dev/null 2>&1; then
    echo "Keycloak admin login ok"
    break
  fi
  i=$((i + 1))
  sleep 2
done

if ! "$KCADM" config credentials --server "$KC_URL" --realm master --user "$KC_ADMIN_USER" --password "$KC_ADMIN_PASSWORD" >/dev/null; then
  echo "Keycloak did not become ready" >&2
  exit 1
fi

"$KCADM" set-password -r "$KC_REALM" --username testuser --new-password testuser

"$KCADM" add-roles -r "$KC_REALM" \
  --uusername service-account-oidc2-introspect \
  --cclientid realm-management \
  --rolename view-clients \
  --rolename view-users || echo "add-roles returned non-zero; checking current roles"

roles=$("$KCADM" get-roles -r "$KC_REALM" --uusername service-account-oidc2-introspect --cclientid realm-management)
echo "$roles"
case "$roles" in
  *view-clients*) ;;
  *) echo "missing view-clients on service-account-oidc2-introspect" >&2; exit 1 ;;
esac
case "$roles" in
  *view-users*) ;;
  *) echo "missing view-users on service-account-oidc2-introspect" >&2; exit 1 ;;
esac
echo "introspection client roles ok"
