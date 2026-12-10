{{- define "reachable.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "reachable.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 52 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "reachable.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "reachable.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "reachable.labels" -}}
app.kubernetes.io/name: {{ include "reachable.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "reachable.selectorLabels" -}}
app.kubernetes.io/name: {{ include "reachable.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Namespaces to deploy into: .Values.namespaces or the release namespace. */}}
{{- define "reachable.namespaces" -}}
{{- if .Values.namespaces -}}
{{- toJson .Values.namespaces -}}
{{- else -}}
{{- toJson (list .Release.Namespace) -}}
{{- end -}}
{{- end -}}

{{/* Arguments of the long-running "reachable serve" (mode=deployment). */}}
{{- define "reachable.serveArgs" -}}
{{- toJson (list "serve" "--listen" (printf ":%v" .Values.serve.port) "--interval" .Values.serve.interval (printf "--report-endpoint=%t" .Values.serve.reportEndpoint)) -}}
{{- end -}}

{{/* Pod spec shared by Job and CronJob. */}}
{{- define "reachable.podTemplate" -}}
metadata:
  labels:
    {{- include "reachable.selectorLabels" . | nindent 4 }}
    {{- with .Values.podLabels }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- with .Values.podAnnotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  restartPolicy: {{ if eq .Values.mode "deployment" }}Always{{ else }}Never{{ end }}
  serviceAccountName: {{ include "reachable.serviceAccountName" . }}
  automountServiceAccountToken: {{ .Values.serviceAccount.automountToken }}
  {{- with .Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.podSecurityContext }}
  securityContext:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  containers:
    - name: reachable
      image: "{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}"
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      {{- if eq .Values.mode "deployment" }}
      args:
        {{- range concat (include "reachable.serveArgs" . | fromJsonArray) .Values.extraArgs }}
        - {{ toString . | toJson }}
        {{- end }}
      ports:
        - name: metrics
          containerPort: {{ .Values.serve.port }}
          protocol: TCP
      readinessProbe:
        httpGet:
          path: /healthz
          port: metrics
      livenessProbe:
        httpGet:
          path: /healthz
          port: metrics
        periodSeconds: 30
      {{- else }}
      args:
        {{- /* Quoted: container args must be strings, and YAML would turn
               extraArgs like [--concurrency, 4] into a number. */}}
        {{- range concat .Values.args .Values.extraArgs }}
        - {{ toString . | toJson }}
        {{- end }}
      {{- end }}
      {{- with .Values.securityContext }}
      securityContext:
        {{- toYaml . | nindent 8 }}
      {{- end }}
      {{- with .Values.resources }}
      resources:
        {{- toYaml . | nindent 8 }}
      {{- end }}
  {{- with .Values.nodeSelector }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.tolerations }}
  tolerations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with .Values.affinity }}
  affinity:
    {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end -}}

{{/* Job name: unique per release revision (a Job's template is immutable). */}}
{{- define "reachable.jobName" -}}
{{- printf "%s-%d" (include "reachable.fullname" .) (int .Release.Revision) | trunc 63 | trimSuffix "-" -}}
{{- end }}
