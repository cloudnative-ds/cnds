{{- define "cnds.name" -}}cnds{{- end -}}
{{- define "cnds.fullname" -}}
{{- $name := include "cnds.name" . -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- define "cnds.serviceAccountName" -}}{{ include "cnds.fullname" . }}-controller-manager{{- end -}}
{{- define "cnds.labels" -}}
app.kubernetes.io/name: {{ include "cnds.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: cnds-{{ .Chart.Version }}
{{- end -}}
{{- define "cnds.watchNamespaces" -}}
{{- if not .Values.watchNamespaces -}}
{{- fail "values.watchNamespaces must list at least one namespace: the operator has no cluster-wide rights" -}}
{{- end -}}
{{- join "," .Values.watchNamespaces -}}
{{- end -}}
