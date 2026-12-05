# Royal Demo Casino (virtual coins only)

Virtual-coins demonstration only. The wallet includes simulated top-up and withdrawal request screens (minimum 150 virtual coins), stored in the browser only. They do not process real payments, bank/UPI transfers, QR payments, cash-outs or payouts. All game results are generated on the server (crypto RNG).

## Install
1. Install Node.js 18+ and PostgreSQL. Create a database: `createdb casino_demo`
2. Set environment variables:
   ```
   export DATABASE_URL=postgres://USER:PASS@localhost:5432/casino_demo
   export JWT_SECRET=$(openssl rand -hex 32)
   export ADMIN_EMAIL=you@example.com     # whoever signs up with this email becomes admin
   ```
3. `npm install && npm start` (tables are created automatically from schema.sql)
4. Open http://localhost:3000 and sign up. Use ADMIN_EMAIL to get the Admin tab.

## Games included
Colour Trading (30s/1m/3m/5m rooms), Aviator, Chicken Road, Mines, Dice, Live Roulette, Lucky Wheel, Slots, Dragon Tiger, Andar Bahar, Baccarat (simplified rules), Teen Patti (vs dealer), Sic Bo (small/big), Plinko, Keno, Number Prediction.

## Notes
- Password reset tokens are printed in the server console (plug in an email service for production).
- Mines/Chicken round state lives in server memory: a restart during a round forfeits that bet.
- Frontend is plain HTML/JS (no build step). Not yet ported to React + Tailwind.
- Not included yet: Blackjack, Poker, Tower, Memory Game, audit-log table.
- Wallet top-up and withdrawal request controls are demo-only browser simulations. No real payment rails, QR codes, bank/UPI details, deposits, cash-outs or payouts are implemented.
- Colour Trading and Aviator are shared rooms: the "players" are the real users connected to your server.
