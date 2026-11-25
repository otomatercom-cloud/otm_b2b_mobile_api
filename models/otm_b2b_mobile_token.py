# -*- coding: utf-8 -*-
import secrets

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
