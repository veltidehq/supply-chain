{{/* Labels of the umbrella's own objects. */}}
{{- define "supply-chain.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/part-of: supply-chain
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{/* The Pods that run the `supply-chain` binary (Deployment, migration Job, maintenance CronJob); the egress policy
selects them. */}}
{{- define "supply-chain.binaryPodLabels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: control-plane
{{- end -}}

{{/* The control-plane image by digest, also for the migration Job. */}}
{{- define "supply-chain.controlPlaneImage" -}}
{{- $ref := required "control-plane.image.ref is required (repository@sha256:<digest>)" (index .Values "control-plane" "image" "ref") -}}
{{- if not (contains "@sha256:" $ref) -}}
{{- fail (printf "control-plane.image.ref must be pinned by digest, got %q" $ref) -}}
{{- end -}}
{{- $ref -}}
{{- end -}}

{{/* Non-secret settings as YAML (string values). The database login is the application login. */}}
{{- define "supply-chain.settings" -}}
{{- $db := .Values.global.postgres.external -}}
{{- $s3 := .Values.global.objectStore.external -}}
{{- $bundledDb := include "supply-chain.postgres.bundled" . -}}
SUPPLY_CHAIN_DB_HOST: {{ include "supply-chain.postgres.host" . | quote }}
SUPPLY_CHAIN_DB_PORT: {{ ternary 5432 $db.port (empty $db.host) | toString | quote }}
SUPPLY_CHAIN_DB_NAME: {{ ternary "supply_chain" $db.database (not (empty $bundledDb)) | quote }}
SUPPLY_CHAIN_DB_USER: {{ include "supply-chain.postgres.appUser" . | quote }}
SUPPLY_CHAIN_DB_SSLMODE: {{ ternary "disable" $db.sslMode (not (empty $bundledDb)) | quote }}
SUPPLY_CHAIN_S3_ENDPOINT: {{ include "supply-chain.objectStore.endpoint" . | quote }}
SUPPLY_CHAIN_S3_BUCKET: {{ $s3.bucket | quote }}
SUPPLY_CHAIN_S3_REGION: {{ $s3.region | quote }}
SUPPLY_CHAIN_S3_PATH_STYLE: {{ ternary true $s3.pathStyle (empty $s3.endpoint) | toString | quote }}
SUPPLY_CHAIN_AIR_GAPPED: {{ .Values.airGapped | toString | quote }}
{{- if $bundledDb }}
SUPPLY_CHAIN_DB_VOLUME_CLAIM: {{ include "supply-chain.postgres.volumeClaim" . | quote }}
{{- else if $db.budget }}
SUPPLY_CHAIN_DB_BUDGET: {{ $db.budget | toString | quote }}
{{- end }}
SUPPLY_CHAIN_DB_HEADROOM_WARN_PERCENT: {{ .Values.storage.headroomWarningPercent | toString | quote }}
{{- with .Values.global.auth }}
SUPPLY_CHAIN_BOOTSTRAP_ADMIN_USERNAME: {{ .bootstrapAdmin.username | quote }}
SUPPLY_CHAIN_SESSION_IDLE_TIMEOUT: {{ .session.idleTimeout | quote }}
SUPPLY_CHAIN_SESSION_MAX_LIFETIME: {{ .session.maxLifetime | quote }}
SUPPLY_CHAIN_SIGN_IN_USERNAME_FAILURES: {{ .signInLimits.usernameFailures | int64 | toString | quote }}
SUPPLY_CHAIN_SIGN_IN_USERNAME_WINDOW: {{ .signInLimits.usernameWindow | quote }}
SUPPLY_CHAIN_SIGN_IN_USERNAME_BLOCK: {{ .signInLimits.usernameBlock | quote }}
SUPPLY_CHAIN_SIGN_IN_ADDRESS_ATTEMPTS: {{ .signInLimits.addressAttempts | int64 | toString | quote }}
SUPPLY_CHAIN_SIGN_IN_ADDRESS_WINDOW: {{ .signInLimits.addressWindow | quote }}
{{- with .oidc }}
{{- if .issuer }}
SUPPLY_CHAIN_OIDC_ISSUER: {{ .issuer | quote }}
SUPPLY_CHAIN_OIDC_CLIENT_ID: {{ required "global.auth.oidc.clientId is required with global.auth.oidc.issuer" .clientId | quote }}
SUPPLY_CHAIN_OIDC_REDIRECT_URL: {{ required "global.auth.oidc.redirectUrl is required with global.auth.oidc.issuer" .redirectUrl | quote }}
SUPPLY_CHAIN_OIDC_SCOPES: {{ join " " .scopes | quote }}
SUPPLY_CHAIN_OIDC_USERNAME_CLAIM: {{ .usernameClaim | quote }}
SUPPLY_CHAIN_OIDC_ROLE_CLAIM: {{ .roleClaim | quote }}
SUPPLY_CHAIN_OIDC_ROLES: {{ .roles | toJson | quote }}
{{- end }}
{{- end }}
{{- end }}
{{- end -}}

{{/* networkPolicy.enabled when set to true or false, otherwise airGapped. */}}
{{- define "supply-chain.networkPolicyEnabled" -}}
{{- $enabled := .Values.networkPolicy.enabled -}}
{{- if or (kindIs "bool" $enabled) (has (toString $enabled) (list "true" "false")) -}}
{{- if eq (toString $enabled) "true" }}true{{ end -}}
{{- else if eq (toString .Values.airGapped) "true" -}}
true
{{- end -}}
{{- end -}}
