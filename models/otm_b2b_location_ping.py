# -*- coding: utf-8 -*-
from datetime import timedelta

from odoo import api, fields, models


class OtmB2bLocationPing(models.Model):
    _name = 'otm.b2b.location.ping'
    _description = 'B2B Field Location Ping'
    _order = 'recorded_at desc, id desc'

    user_id = fields.Many2one('res.users', string='Executive', required=True, index=True, ondelete='cascade')
    trip_id = fields.Many2one('otm.b2b.day.trip', string='Day Trip', index=True, ondelete='set null')
    latitude = fields.Float(digits=(16, 6), required=True)
    longitude = fields.Float(digits=(16, 6), required=True)
    accuracy = fields.Float(string='Accuracy (m)')
    recorded_at = fields.Datetime(string='Recorded At', required=True, index=True)
    map_url = fields.Char(string='Map', compute='_compute_map_url')

    @api.depends('latitude', 'longitude')
    def _compute_map_url(self):
        for rec in self:
            rec.map_url = 'https://www.google.com/maps?q=%s,%s' % (rec.latitude, rec.longitude)

    @api.model
    def _cron_purge_old_pings(self):
        limit = fields.Datetime.now() - timedelta(days=90)
        self.sudo().search([('recorded_at', '<', limit)]).unlink()
