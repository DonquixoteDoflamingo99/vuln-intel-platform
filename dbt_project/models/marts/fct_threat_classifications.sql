{{
    config(
        materialized='table'
    )
}}

-- Fact table for threat classification analytics
-- Enables analysis of threat patterns, attack vectors, and abuse signals

with classifications as (
    select * from {{ ref('stg_llm_classifications') }}
),

vulnerabilities as (
    select
        cve_id,
        cvss_score,
        cvss_severity,
        is_cisa_kev,
        known_ransomware_use,
        published_date
    from {{ ref('dim_vulnerabilities') }}
),

fact_table as (
    select
        c.cve_id,
        c.threat_category,
        c.attack_vector,
        c.exploit_maturity,
        c.attack_complexity,
        c.requires_user_interaction,
        c.recommended_priority,
        c.confidence_score,
        c.classified_at,

        -- Vulnerability context
        v.cvss_score,
        v.cvss_severity,
        v.is_cisa_kev,
        v.known_ransomware_use,
        v.published_date,

        -- Abuse signal counts
        jsonb_array_length(c.abuse_signals) as abuse_signal_count,

        -- Individual abuse signals as boolean columns
        case when c.abuse_signals::text like '%ransomware%' then true else false end as is_ransomware,
        case when c.abuse_signals::text like '%apt_associated%' then true else false end as is_apt_associated,
        case when c.abuse_signals::text like '%botnet%' then true else false end as is_botnet,
        case when c.abuse_signals::text like '%cryptomining%' then true else false end as is_cryptomining,
        case when c.abuse_signals::text like '%data_theft%' then true else false end as is_data_theft,
        case when c.abuse_signals::text like '%wiper%' then true else false end as is_wiper,
        case when c.abuse_signals::text like '%lateral_movement%' then true else false end as is_lateral_movement,
        case when c.abuse_signals::text like '%initial_access%' then true else false end as is_initial_access,

        -- Time-based fields for trend analysis
        date_trunc('week', v.published_date)::date as published_week,
        date_trunc('month', v.published_date)::date as published_month,
        date_trunc('week', c.classified_at)::date as classified_week

    from classifications c
    inner join vulnerabilities v on c.cve_id = v.cve_id
)

select * from fact_table
