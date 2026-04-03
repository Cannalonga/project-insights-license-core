# Project Insights Licensing Backend (Stage 1)

Base estrutural do novo licenciamento centralizado no Supabase.

Escopo desta etapa:
- modelagem mínima do banco
- constraints críticas
- segurança estrutural inicial
- Edge Functions: issue-license, activate-license, validate-license

Fora de escopo nesta etapa:
- app desktop
- painel administrativo
- revogação, reemissão e heartbeat
- billing, landing ou qualquer integração comercial

## Estrutura

- `supabase/migrations/20260403_001_init_licensing.sql`
- `supabase/functions/_shared/`
- `supabase/functions/issue-license/index.ts`
- `supabase/functions/activate-license/index.ts`
- `supabase/functions/validate-license/index.ts`

## Secrets esperados no Supabase

- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`
- `LICENSING_ADMIN_TOKEN`
- `OFFLINE_TRUST_HOURS` (opcional, default 168)

## Observação

As funções foram desenhadas para serem a única superfície de decisão crítica. Nenhuma tabela deve ser acessada diretamente pelo cliente.
