{{
    config(
        materialized='table'
    )
}}

-- Report: Vulnerabilities with detected abuse signals
-- Highlights CVEs that show indicators of active malicious use

with enriched_vulns as (
    select * from {{ ref('dim_vulnerabilities_enriched') }}
    where is_llm_enriched = true
),

abuse_report as (
    select
        cve_id,
        description,
        cvss_score,
        cvss_severity,
        threat_category,
        exploit_maturity,
        recommended_priority,
        computed_risk_score,

        -- CISA KEV status
        is_cisa_kev,
        kev_due_date,
        known_ransomware_use,

        -- Abuse signals
        abuse_signals,
        has_ransomware_signal,
        has_apt_signal,
        has_botnet_signal,
        has_cryptomining_signal,
        has_data_theft_signal,

        -- Count of abuse signals
        (
            case when has_ransomware_signal then 1 else 0 end +
            case when has_apt_signal then 1 else 0 end +
            case when has_botnet_signal then 1 else 0 end +
            case when has_cryptomining_signal then 1 else 0 end +
            case when has_data_theft_signal then 1 else 0 end
        ) as total_abuse_signals,

        -- LLM analysis
        potential_impact,
        llm_reasoning,
        llm_confidence,

        -- Dates
        published_date,
        llm_classified_at

    from enriched_vulns
    where
        -- Has at least one abuse signal (excluding none_detected)
        abuse_signals::text != '["none_detected"]'
        and (
            has_ransomware_signal
            or has_apt_signal
            or has_botnet_signal
            or has_cryptomining_signal
            or has_data_theft_signal
        )
)

select *
from abuse_report
order by
    computed_risk_score desc,
    total_abuse_signals desc,
    cvss_score desc nulls last
