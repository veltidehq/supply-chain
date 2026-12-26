{{/* Storage settings shared by the umbrella and its subcharts; they read only .Release and .Values.global. */}}

{{- define "supply-chain.postgres.bundled" -}}
{{- if not .Values.global.postgres.external.host }}true{{ end -}}
{{- end -}}

{{- define "supply-chain.postgres.host" -}}
{{- .Values.global.postgres.external.host | default (printf "%s-postgres-age" (.Release.Name | trunc 39 | trimSuffix "-")) -}}
{{- end -}}

{{/* The PersistentVolumeClaim of the bundled database Pod (StatefulSet claim template `data`, ordinal 0). */}}
{{- define "supply-chain.postgres.volumeClaim" -}}
{{- printf "data-%s-0" (include "supply-chain.postgres.host" .) -}}
{{- end -}}

{{- define "supply-chain.postgres.ownerSecret" -}}
{{- if include "supply-chain.postgres.bundled" . -}}
{{- printf "%s-postgres-owner" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- required "global.postgres.external.ownerSecret is required with an external database" .Values.global.postgres.external.ownerSecret -}}
{{- end -}}
{{- end -}}

{{- define "supply-chain.postgres.appSecret" -}}
{{- if include "supply-chain.postgres.bundled" . -}}
{{- printf "%s-postgres-app" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- required "global.postgres.external.appSecret is required with an external database" .Values.global.postgres.external.appSecret -}}
{{- end -}}
{{- end -}}

{{- define "supply-chain.postgres.superuserSecret" -}}
{{- printf "%s-postgres-superuser" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* The bundled logins and database are fixed names; external ones come from values. */}}
{{- define "supply-chain.postgres.ownerUser" -}}
{{- if include "supply-chain.postgres.bundled" . }}supply_chain_owner{{ else }}{{ .Values.global.postgres.external.ownerUser }}{{ end -}}
{{- end -}}

{{- define "supply-chain.postgres.appUser" -}}
{{- if include "supply-chain.postgres.bundled" . }}supply_chain_app{{ else }}{{ .Values.global.postgres.external.appUser }}{{ end -}}
{{- end -}}

{{- define "supply-chain.objectStore.bundled" -}}
{{- if not .Values.global.objectStore.external.endpoint }}true{{ end -}}
{{- end -}}

{{- define "supply-chain.objectStore.endpoint" -}}
{{- .Values.global.objectStore.external.endpoint | default (printf "http://%s-seaweedfs:8333" (.Release.Name | trunc 42 | trimSuffix "-")) -}}
{{- end -}}

{{- define "supply-chain.objectStore.secret" -}}
{{- if include "supply-chain.objectStore.bundled" . -}}
{{- printf "%s-s3" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- required "global.objectStore.external.secret is required with an external object store" .Values.global.objectStore.external.secret -}}
{{- end -}}
{{- end -}}

{{/* The ConfigMap of non-secret SUPPLY_CHAIN_* settings that the control plane reads. */}}
{{- define "supply-chain.settingsName" -}}
{{- printf "%s-settings" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* The bootstrap admin password Secret (key `password`): an existing one, or the generated one. */}}
{{- define "supply-chain.bootstrapAdmin.secret" -}}
{{- .Values.global.auth.bootstrapAdmin.existingSecret | default (printf "%s-bootstrap-admin" .Release.Name | trunc 63 | trimSuffix "-") -}}
{{- end -}}

{{/* The master key Secret (keys `master-key`, optional `previous-master-key`): an existing one, or the generated one. */}}
{{- define "supply-chain.masterKey.secret" -}}
{{- .Values.global.credentials.existingSecret | default (printf "%s-master-key" .Release.Name | trunc 63 | trimSuffix "-") -}}
{{- end -}}

{{/* Secret values of the `supply-chain` binary: name, Secret and key. Owner login for the Job only; the bootstrap admin
password, the master key and the OIDC client secret for the control plane only (the pre-upgrade Job must not wait for them). */}}
{{- define "supply-chain.secretEnv" -}}
- name: SUPPLY_CHAIN_DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ if .owner }}{{ include "supply-chain.postgres.ownerSecret" .context }}{{ else }}{{ include "supply-chain.postgres.appSecret" .context }}{{ end }}
      key: password
- name: SUPPLY_CHAIN_S3_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef:
      name: {{ include "supply-chain.objectStore.secret" .context }}
      key: access-key-id
- name: SUPPLY_CHAIN_S3_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "supply-chain.objectStore.secret" .context }}
      key: secret-access-key
{{- if not .owner }}
- name: SUPPLY_CHAIN_BOOTSTRAP_ADMIN_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "supply-chain.bootstrapAdmin.secret" .context }}
      key: password
- name: SUPPLY_CHAIN_MASTER_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "supply-chain.masterKey.secret" .context }}
      key: master-key
- name: SUPPLY_CHAIN_PREVIOUS_MASTER_KEY
  valueFrom:
    secretKeyRef:
      name: {{ include "supply-chain.masterKey.secret" .context }}
      key: previous-master-key
      optional: true
{{- with .context.Values.global.auth.oidc }}
{{- if and .issuer .existingSecret }}
- name: SUPPLY_CHAIN_OIDC_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ .existingSecret }}
      key: client-secret
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/* A generated secret value that `helm upgrade` keeps: the existing Secret's key, else a new random one. */}}
{{- define "supply-chain.keepOrGenerate" -}}
{{- $existing := lookup "v1" "Secret" .context.Release.Namespace .name -}}
{{- if and $existing (hasKey ($existing.data | default dict) .key) -}}
{{- index $existing.data .key | b64dec -}}
{{- else -}}
{{- randAlphaNum (.length | default 32) -}}
{{- end -}}
{{- end -}}

{{/* The Pods that use the object store (control plane, migration Job); the object store ingress policy admits
only them, so the maintenance CronJob, which also runs the binary, does not get this label. */}}
{{- define "supply-chain.objectStoreClientLabel" -}}
supply-chain.veltide.internal/object-store-client: "true"
{{- end -}}
