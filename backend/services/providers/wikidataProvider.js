/**
 * Wikidata Public Entity & Official Website Provider
 * Helps resolve official company websites (P856) and disambiguate organizations.
 */
async function searchWikidata(companyName, options = {}) {
  const query = String(companyName || '').trim();
  const providerName = 'Wikidata Organization Knowledge Base';
  if (!query) {
    return { provider: providerName, status: 'skipped', entities: [], reason: 'No company name supplied.' };
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), options.timeoutMs || 5500);

  try {
    const searchUrl = `https://www.wikidata.org/w/api.php?action=wbsearchentities&search=${encodeURIComponent(query)}&language=en&limit=6&format=json`;
    const searchResp = await fetch(searchUrl, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'VeriSafe-CompanyVerifier/1.0'
      }
    });

    if (!searchResp.ok) {
      return {
        provider: providerName,
        status: 'unavailable',
        entities: [],
        reason: `Wikidata API returned HTTP ${searchResp.status}.`
      };
    }

    const searchData = await searchResp.json();
    const hits = Array.isArray(searchData.search) ? searchData.search : [];
    if (hits.length === 0) {
      return { provider: providerName, status: 'no_match', entities: [], reason: 'No matching entities in Wikidata.' };
    }

    const ids = hits.map((h) => h.id).join('|');
    const detailUrl = `https://www.wikidata.org/w/api.php?action=wbgetentities&ids=${encodeURIComponent(ids)}&props=labels|descriptions|claims&languages=en&format=json`;
    const detailResp = await fetch(detailUrl, {
      signal: controller.signal,
      headers: {
        Accept: 'application/json',
        'User-Agent': 'VeriSafe-CompanyVerifier/1.0'
      }
    });

    if (!detailResp.ok) {
      return {
        provider: providerName,
        status: 'unavailable',
        entities: [],
        reason: `Wikidata detail fetch returned HTTP ${detailResp.status}.`
      };
    }

    const detailData = await detailResp.json();
    const entitiesMap = detailData.entities || {};

    const entities = [];
    for (const hit of hits) {
      const ent = entitiesMap[hit.id];
      if (!ent || !ent.claims) continue;

      const claims = ent.claims;
      const officialWebsite = claims.P856 && claims.P856[0] && claims.P856[0].mainsnak &&
        claims.P856[0].mainsnak.datavalue && claims.P856[0].mainsnak.datavalue.value;

      const lei = claims.P1278 && claims.P1278[0] && claims.P1278[0].mainsnak &&
        claims.P1278[0].mainsnak.datavalue && claims.P1278[0].mainsnak.datavalue.value;

      const openCorpId = claims.P1320 && claims.P1320[0] && claims.P1320[0].mainsnak &&
        claims.P1320[0].mainsnak.datavalue && claims.P1320[0].mainsnak.datavalue.value;

      const cinIndia = claims.P3220 && claims.P3220[0] && claims.P3220[0].mainsnak &&
        claims.P3220[0].mainsnak.datavalue && claims.P3220[0].mainsnak.datavalue.value;

      const isOrganizationSignal = Boolean(officialWebsite || lei || openCorpId || cinIndia ||
        /company|corporation|enterprise|software|bank|technology|startup|firm|limited|inc\.|llc|organization|university|institute/i.test(hit.description || ''));

      if (!isOrganizationSignal) continue;

      entities.push({
        entityId: `wd:${hit.id}`,
        provider: providerName,
        registeredName: (ent.labels && ent.labels.en && ent.labels.en.value) || hit.label,
        description: (ent.descriptions && ent.descriptions.en && ent.descriptions.en.value) || hit.description || '',
        registrationNumber: cinIndia || lei || openCorpId || hit.id,
        lei: lei || null,
        status: 'Listed in Knowledge Base',
        jurisdiction: 'Global',
        address: '',
        officialWebsite: officialWebsite || null,
        sourceUrl: `https://www.wikidata.org/wiki/${hit.id}`,
        rawConfidence: officialWebsite ? 'knowledge_base_with_website' : 'knowledge_base'
      });
    }

    return {
      provider: providerName,
      status: entities.length > 0 ? 'ok' : 'no_match',
      entities,
      reason: entities.length > 0
        ? `Found ${entities.length} organization record(s) in Wikidata.`
        : 'Search hits did not match verifiable corporate/organization entities.'
    };
  } catch (err) {
    return {
      provider: providerName,
      status: 'unavailable',
      entities: [],
      reason: err.name === 'AbortError'
        ? 'Wikidata lookup timed out.'
        : `Wikidata unavailable (${err.message || 'network error'}).`
    };
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { searchWikidata };
