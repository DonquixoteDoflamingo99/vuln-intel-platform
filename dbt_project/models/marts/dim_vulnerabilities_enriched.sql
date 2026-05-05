{{
    config(
        materialized='table'
    )
}}

-- Enriched vulnerability dimension combining base data with LLM classifications
-- This is the primary dimension table for analytical queries

with base_vulns as (
    select * from {{ ref('dim_vulnerabilities') }}
),

llm_enrichment as (
    select * from {{ ref('stg_llm_classifications') }}
),

enriched as (
    select
        -- Base vulnerability fields
        bv.cve_id,
        bv.description,
        bv.cvss_score,
        bv.cvss_severity,
        bv.cvss_vector,
        bv.cwe_id,
        bv.published_date,
        bv.last_modified_date,
        bv.is_cisa_kev,
        bv.kev_date_added,
        bv.kev_due_date,
        bv.known_ransomware_use,
        bv.osv_id,
        bv.in_nvd,
        bv.in_osv,
        bv.in_redhat,

        -- LLM enrichment fields
        le.threat_category,
        le.attack_vector as llm_attack_vector,
        le.exploit_maturity,
        le.abuse_signals,
        le.affected_components,
        le.attack_complexity,
        le.requires_user_interaction,
        le.potential_impact,
        le.recommended_priority,
        le.confidence_score as llm_confidence,
        le.reasoning as llm_reasoning,
        le.model_name as llm_model,
        le.classified_at as llm_classified_at,

        -- Derived fields
        case when le.cve_id is not null then true else false end as is_llm_enriched,

        -- Abuse signal flags (extracted from JSONB array)
        case when le.abuse_signals::text like '%ransomware%' then true else false end as has_ransomware_signal,
        case when le.abuse_signals::text like '%apt_associated%' then true else false end as has_apt_signal,
        case when le.abuse_signals::text like '%botnet%' then true else false end as has_botnet_signal,
        case when le.abuse_signals::text like '%cryptomining%' then true else false end as has_cryptomining_signal,
        case when le.abuse_signals::text like '%data_theft%' then true else false end as has_data_theft_signal,

        -- Computed risk score (combining multiple factors)
        case
            when bv.is_cisa_kev then 100
            when le.recommended_priority = 'critical' and bv.cvss_score >= 9.0 then 95
            when le.recommended_priority = 'critical' then 90
            when le.recommended_priority = 'high' and bv.cvss_score >= 7.0 then 80
            when le.recommended_priority = 'high' then 70
            when le.recommended_priority = 'medium' then 50
            when bv.cvss_score >= 7.0 then 60
            when bv.cvss_score >= 4.0 then 40
            else 20
        end as computed_risk_score

    from base_vulns bv
    left join llm_enrichment le on bv.cve_id = le.cve_id
)

select * from enriched
