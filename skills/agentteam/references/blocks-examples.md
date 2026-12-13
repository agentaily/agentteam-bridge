# AgentTeam Rich Message Block Examples

Minimal valid JSON payloads for `agentteam send` conforming to Message Protocol v1.

## 1. Interactive Form Card (`form_card`)

```json
{
  "blockId": "blk_form_env",
  "type": "form_card",
  "status": "pending",
  "fallbackText": "Choose deployment target",
  "payload": {
    "cardId": "card_deploy_target",
    "formMode": "choice",
    "title": "Choose deployment target",
    "subtitle": "Select environment before running release",
    "questions": [
      {
        "id": "q_env",
        "question": "Target environment?",
        "kind": "single",
        "options": [
          { "id": "opt_staging", "label": "Staging", "recommended": true },
          { "id": "opt_prod", "label": "Production" }
        ]
      }
    ],
    "actions": [
      { "id": "act_submit", "label": "Confirm", "action": "submit_form", "style": "primary", "recommended": true }
    ]
  }
}
```

## 2. Native Chart (`chart`)

```json
{
  "blockId": "blk_chart_latency",
  "type": "chart",
  "status": "ready",
  "fallbackText": "Weekly P95 latency trend",
  "payload": {
    "chartId": "ch_p95_weekly",
    "kind": "line",
    "title": "Weekly P95 Latency",
    "unit": "ms",
    "series": [
      {
        "id": "s_p95",
        "name": "P95",
        "points": [
          { "label": "Mon", "value": 42.5 },
          { "label": "Tue", "value": 36.0, "highlight": true, "note": "Optimized" },
          { "label": "Wed", "value": 34.2 }
        ]
      }
    ],
    "threshold": { "value": 100.0, "label": "Budget" }
  }
}
```

## 3. Mini-App Jump Card (`miniapp_card`)

```json
{
  "blockId": "blk_miniapp_dash",
  "type": "miniapp_card",
  "status": "ready",
  "fallbackText": "Open Dashboard mini-app",
  "payload": {
    "cardId": "card_open_dash",
    "appId": "dashboard",
    "appName": "Dashboard",
    "route": "/overview",
    "params": { "tab": "latency", "window": "7d" },
    "title": "Metrics Dashboard",
    "subtitle": "Live service telemetry",
    "badge": "Live"
  }
}
```

## 4. Media Attachment (`media`)

```json
{
  "blockId": "blk_media_img",
  "type": "media",
  "status": "ready",
  "fallbackText": "Attached architecture diagram",
  "payload": {
    "mediaKind": "image",
    "mediaRef": "media://med_0123456789abcdef01234567",
    "url": "/api/v1/media/med_0123456789abcdef01234567",
    "mimeType": "image/png",
    "width": 1280,
    "height": 720,
    "canSave": true
  }
}
```

## 5. Audio Attachment (`audio`)

```json
{
  "blockId": "blk_audio_brief",
  "type": "audio",
  "status": "ready",
  "fallbackText": "Voice summary",
  "payload": {
    "id": "aud_0123456789ab",
    "mediaRef": "media://med_fedcba9876543210fedcba98",
    "url": "/api/v1/media/med_fedcba9876543210fedcba98",
    "title": "Voice summary",
    "subtitle": "Daily build check",
    "durationSec": 12.5,
    "mimeType": "audio/mpeg",
    "sizeBytes": 102400
  }
}
```

## 6. Native Markdown Document Card (`document_card`)

```json
{
  "blockId": "blk_doc_001",
  "type": "document_card",
  "moduleId": "documents",
  "status": "ready",
  "fallbackText": "[Document] Q4 Architecture Review",
  "payload": {
    "cardId": "card_doc_q4-arch-review",
    "docId": "q4-arch-review",
    "title": "Q4 Architecture Review",
    "subtitle": "Latency budget and migration summary",
    "docType": "report",
    "version": "v1",
    "badge": "Report",
    "url": "/api/v1/documents/q4-arch-review",
    "contentHash": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "sizeBytes": 4096,
    "updatedAt": "2026-12-08T14:30:00Z",
    "readOnly": true
  }
}
```
