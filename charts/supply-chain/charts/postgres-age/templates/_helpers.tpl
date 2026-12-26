{{/* <release>-postgres-age (the database host); at most 52 characters for the controller-revision-hash label. */}}
{{- define "postgresAge.fullname" -}}
{{- printf "%s-postgres-age" (.Release.Name | trunc 39 | trimSuffix "-") -}}
{{- end -}}

{{/* Global name: the umbrella's egress policy selects these Pods. */}}
{{- define "supply-chain.postgresAge.selectorLabels" -}}
app.kubernetes.io/name: supply-chain-postgres-age
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "postgresAge.labels" -}}
{{ include "supply-chain.postgresAge.selectorLabels" . }}
app.kubernetes.io/component: database
app.kubernetes.io/part-of: supply-chain
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}
