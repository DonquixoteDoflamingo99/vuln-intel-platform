{{
    config(
        materialized='view'
    )
}}

-- Staging model for LLM-based threat classifications
-- Source: enrichment.llm_classifications (populated by Vertex AI enrichment pipeline)

select
    cve_id,
    threat_category,
    attack_vector,
    exploit_maturity,
    abuse_signals,
    affected_components,
    attack_complexity,
    requires_user_interaction,
    potential_impact,
    recommended_priority,
    confidence_score,
    reasoning,
    model_name,
    classified_at

from {{ source('enrichment', 'llm_classifications') }}
where confidence_score >= 0.3  -- Filter low-confidence classifications
