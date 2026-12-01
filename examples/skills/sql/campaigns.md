---
collection: campaigns
environment: prod
database: db-appdb-prod
---
Uma linha por campanha.

- `brand_id` liga em `brands.id`.
- Campanhas apagadas têm `deleted_at` preenchido: filtre `deleted_at IS NULL`.
- Para métricas de histórico, ignore as marcas internas de teste (171, 216, 446, 689, 793).
