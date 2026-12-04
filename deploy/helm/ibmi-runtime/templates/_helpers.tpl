{{/*
Expand the name of the chart.
*/}}
{{- define "ibmi-runtime.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "ibmi-runtime.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "ibmi-runtime.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels.
*/}}
{{- define "ibmi-runtime.labels" -}}
helm.sh/chart: {{ include "ibmi-runtime.chart" . }}
{{ include "ibmi-runtime.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/part-of: ilerun
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels.
*/}}
{{- define "ibmi-runtime.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ibmi-runtime.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: runtime
{{- end }}

{{/*
Create the name of the service account to use.
*/}}
{{- define "ibmi-runtime.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ibmi-runtime.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Nginx edge gateway fullname and labels (scales independently of runtime).
*/}}
{{- define "ibmi-runtime.nginxFullname" -}}
{{- printf "%s-nginx" (include "ibmi-runtime.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ibmi-runtime.nginxSelectorLabels" -}}
app.kubernetes.io/name: {{ include "ibmi-runtime.name" . }}-nginx
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
{{- end }}

{{- define "ibmi-runtime.nginxLabels" -}}
helm.sh/chart: {{ include "ibmi-runtime.chart" . }}
{{ include "ibmi-runtime.nginxSelectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/part-of: ilerun
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}
