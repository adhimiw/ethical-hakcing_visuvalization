# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  AuthGuard Lab — Complete Ethical Hacking Project
#  8 Modules | Docker | Ollama (RTX 4050) | No Internet
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

.PHONY: up down build logs attack mail summary clean status

# ── Start all services ─────────────────────────────────────
up:
	docker compose up -d
	@echo ""
	@echo "  ██████╗ ██╗   ██╗ ████████╗██╗  ██╗ "
	@echo "  ██╔══██╗╚██╗ ██╔╝ ╚══██╔══╝██║  ██║ "
	@echo "  ██████╔╝ ╚████╔╝     ██║   ███████║ "
	@echo "  ██╔══██╗  ╚██╔╝      ██║   ██╔══██║ "
	@echo "  ██████╔╝   ██║       ██║   ██║  ██║ "
	@echo "  ╚═════╝    ╚═╝       ╚═╝   ╚═╝  ╚═╝ "
	@echo ""
	@echo "  🔐 AuthGuard Lab Running!"
	@echo ""
	@echo "  Module Pages:"
	@echo "    M1: Auth     → http://localhost:5173/login"
	@echo "    M2: SQLi     → http://localhost:5173/lab/sqli"
	@echo "    M3: XSS      → http://localhost:5173/lab/xss"
	@echo "    M4: JWT      → http://localhost:5173/lab/jwt"
	@echo "    M5: Upload   → http://localhost:5173/lab/upload"
	@echo "    M6: IDOR     → http://localhost:5173/lab/idor"
	@echo "    M7: CSRF     → http://localhost:5173/lab/csrf"
	@echo "    M8: Recon    → http://localhost:5173/lab/recon"
	@echo ""
	@echo "  Tools:"
	@echo "    Dashboard    → http://localhost:5173/dashboard"
	@echo "    MailHog      → http://localhost:8025"
	@echo "    LLM Agent    → http://localhost:5050"
	@echo "    Backend API  → http://localhost:3001/health"

# ── Stop all ───────────────────────────────────────────────
down:
	docker compose down

# ── Build / rebuild ────────────────────────────────────────
build:
	docker compose build --no-cache

# ── Live logs ──────────────────────────────────────────────
logs:
	docker compose logs -f backend ollama-agent

logs-all:
	docker compose logs -f

# ── Status check ───────────────────────────────────────────
status:
	@echo "=== Container Status ==="
	@docker compose ps
	@echo ""
	@echo "=== Backend Health ==="
	@curl -s http://localhost:3001/health | python3 -m json.tool 2>/dev/null || echo "Backend not ready"
	@echo ""
	@echo "=== LLM Agent ==="
	@curl -s http://localhost:5050/status | python3 -m json.tool 2>/dev/null || echo "LLM agent not ready"

# ── Pull Ollama model manually ─────────────────────────────
pull-model:
	docker exec authguard-ollama ollama pull llama3.2:3b

# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
# ATTACK SIMULATIONS
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

# Run ALL attack simulations
attack:
	docker compose run --rm attacker-sim --all

# Individual modules
attack-auth:
	docker compose run --rm attacker-sim --module auth

attack-sqli:
	docker compose run --rm attacker-sim --module sqli

attack-xss:
	docker compose run --rm attacker-sim --module xss

attack-jwt:
	docker compose run --rm attacker-sim --module jwt

attack-upload:
	docker compose run --rm attacker-sim --module upload

attack-idor:
	docker compose run --rm attacker-sim --module idor

attack-csrf:
	docker compose run --rm attacker-sim --module csrf

attack-recon:
	docker compose run --rm attacker-sim --module recon

# ── LLM outputs ────────────────────────────────────────────
summary:
	@curl -s http://localhost:5050/summary | python3 -m json.tool

leaderboard:
	@curl -s http://localhost:5050/leaderboard | python3 -m json.tool

# ── Open MailHog ───────────────────────────────────────────
mail:
	@xdg-open http://localhost:8025 2>/dev/null || open http://localhost:8025 2>/dev/null || echo "Open: http://localhost:8025"

# ── Wipe everything (DESTRUCTIVE) ─────────────────────────
clean:
	docker compose down -v --remove-orphans
	@echo "⚠️  All data wiped (volumes deleted)"
