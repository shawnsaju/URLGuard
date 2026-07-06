# Generated migration for threat intelligence features

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('checker', '0003_blacklistedurl_delete_blacklisteddomain_and_more'),
    ]

    operations = [
        # ── Remove old fields that were in 0003 ────────────────────────
        migrations.RemoveField(
            model_name='scanhistory',
            name='blacklist_hit',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='whitelist_hit',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='cache_source',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='hop_count',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='is_obfuscated',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='typosquat_distance',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='typosquat_target',
        ),
        migrations.RemoveField(
            model_name='scanhistory',
            name='final_url',
        ),
        # ── Delete BlacklistedURL model (now handled in-code) ──────────
        migrations.DeleteModel(
            name='BlacklistedURL',
        ),
        # ── Add new threat intelligence fields ─────────────────────────
        migrations.AddField(
            model_name='scanhistory',
            name='ip_address',
            field=models.CharField(blank=True, default='', max_length=45),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='web_server',
            field=models.CharField(blank=True, default='', max_length=200),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='domain_age_days',
            field=models.IntegerField(blank=True, default=None, help_text='Days since domain registration', null=True),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='domain_creation_date',
            field=models.CharField(blank=True, default='', help_text='Domain registration date (YYYY-MM-DD)', max_length=20),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='registrar',
            field=models.CharField(blank=True, default='', max_length=200),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='is_whitelisted',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='is_blacklisted',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='blacklist_reason',
            field=models.CharField(blank=True, default='', max_length=300),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='typosquatting_detected',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='typosquatting_target',
            field=models.CharField(blank=True, default='', max_length=100),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='typosquatting_distance',
            field=models.IntegerField(blank=True, default=None, null=True),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='phishing_detected',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='malware_detected',
            field=models.BooleanField(default=False),
        ),
        migrations.AddField(
            model_name='scanhistory',
            name='threat_score',
            field=models.IntegerField(default=0, help_text='Composite threat score 0-100'),
        ),
    ]
