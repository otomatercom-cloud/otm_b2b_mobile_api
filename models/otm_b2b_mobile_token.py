# -*- coding: utf-8 -*-
import secrets

from datetime import timedelta

from odoo import api, fields, models


class OtmB2bMobileToken(models.Model):
    """One row per logged-in device/app install. The Flutter app sends this
    token back on every call (header X-Mobile-Token) instead of an Odoo
    session cookie - simpler for a mobile HTTP client, and easy to revoke
    a single lost/stolen phone without touching the user's own password."""
    _name = 'otm.b2b.mobile.token'
    _description = 'B2B Mobile App Session'
    _order = 'create_date desc'
    _rec_name = 'device'

    user_id = fields.Many2one('res.users', string='User', required=True, index=True, ondelete='cascade')
    token = fields.Char(string='Token', required=True, index=True, copy=False)
    device = fields.Char(string='Device', help='Free text sent by the app (e.g. phone model).')
    last_used = fields.Datetime(string='Last Used')

    _sql_constraints = [
        ('token_unique', 'unique(token)', 'A mobile token must be unique.'),
    ]

    @api.model
    def _generate_token(self):
        return secrets.token_hex(24)

    # ---- security: expiry, cap, revoke ---------------------------------
    MAX_TOKENS_PER_USER = 5
    DEFAULT_IDLE_DAYS = 30
    TOUCH_EVERY = timedelta(minutes=5)

    @api.model
    def _idle_days(self):
        try:
            val = int(self.env['ir.config_parameter'].sudo().get_param(
                'otm_b2b_mobile_api.token_idle_days') or self.DEFAULT_IDLE_DAYS)
        except ValueError:
            val = self.DEFAULT_IDLE_DAYS
        return max(val, 1)

    @api.model
    def _lookup(self, token):
        """Return the user for a valid, non-expired token (else None).
        Expired/deactivated -> token row deleted. last_used is only
        written every few minutes (avoids a DB write per request)."""
        rec = self.sudo().search([('token', '=', token)], limit=1)
        if not rec:
            return None
        now = fields.Datetime.now()
        last = rec.last_used or rec.create_date or now
        if now - last > timedelta(days=self._idle_days()) or not rec.user_id.active:
            rec.unlink()
            return None
        if now - last > self.TOUCH_EVERY:
            rec.write({'last_used': now})
        return rec.user_id

    @api.model
    def _enforce_cap(self, user):
        """Keep only the newest (MAX-1) tokens so the new login fits."""
        rows = self.sudo().search([('user_id', '=', user.id)], order='create_date desc, id desc')
        if len(rows) >= self.MAX_TOKENS_PER_USER:
            rows[self.MAX_TOKENS_PER_USER - 1:].unlink()

    @api.model
    def _cron_purge_expired(self):
        limit = fields.Datetime.now() - timedelta(days=self._idle_days())
        self.sudo().search(['|', ('last_used', '<', limit),
                            '&', ('last_used', '=', False), ('create_date', '<', limit)]).unlink()
