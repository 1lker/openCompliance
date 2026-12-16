{{- define "oc.labels" -}}
app.kubernetes.io/name: open-compliance
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end }}

{{- define "oc.image" -}}
{{ .Values.image.repository }}:{{ required "Set image.tag when installing from source" (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}

{{- define "oc.security" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}
