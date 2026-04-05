"""HackerOne scraper - largest bug bounty platform."""
from __future__ import annotations

import base64
from ..models import BountyProgram, ProgramScope, AssetType
from .base import PlatformScraper


class HackerOneScraper(PlatformScraper):
    name = "hackerone"
    API_URL = "https://api.hackerone.com/v1"
    GRAPHQL_URL = "https://hackerone.com/graphql"

    def _auth_headers(self) -> dict[str, str]:
        if self.api_key and self.username:
            creds = base64.b64encode(f"{self.username}:{self.api_key}".encode()).decode()
            return {"Authorization": f"Basic {creds}", "Accept": "application/json"}
        return {"Accept": "application/json"}

    @staticmethod
    def _map_asset_type(raw: str) -> AssetType:
        return {
            "URL": AssetType.URL, "WILDCARD": AssetType.WILDCARD,
            "API": AssetType.API, "APPLE_STORE_APP_ID": AssetType.MOBILE,
            "GOOGLE_PLAY_APP_ID": AssetType.MOBILE, "SOURCE_CODE": AssetType.SOURCE_CODE,
        }.get(raw, AssetType.OTHER)

    async def fetch_programs(self, page: int = 1, per_page: int = 25) -> list[BountyProgram]:
        # Try API first, fallback to GraphQL
        if self.api_key:
            return await self._fetch_api(page, per_page)
        return await self._fetch_graphql(page, per_page)

    async def _fetch_api(self, page: int, per_page: int) -> list[BountyProgram]:
        try:
            resp = await self.http.get(
                f"{self.API_URL}/hackers/programs",
                headers=self._auth_headers(),
                params={
                    "page[number]": page,
                    "page[size]": min(per_page, 100),
                    "filter[offers_bounties]": "true",
                    "filter[submission_state]": "open",
                },
            )
            if resp.status_code == 401:
                self.logger.warning("API auth failed, falling back to GraphQL")
                return await self._fetch_graphql(page, per_page)
            if resp.status_code != 200:
                self.logger.error(f"API error {resp.status_code}")
                return []
            return self._parse_api(resp.json())
        except Exception as e:
            self.logger.error(f"API fetch failed: {e}")
            return []

    async def _fetch_graphql(self, page: int, per_page: int) -> list[BountyProgram]:
        query = """
        query($cursor: String, $count: Int) {
          teams(first: $count, after: $cursor, offers_bounties: true, state: public_mode) {
            edges {
              node {
                _id handle name url offers_bounties submission_state
                started_accepting_at
                most_recent_sla_snapshot { median_time_to_first_response median_time_to_resolution }
                top_bounty_lower_range top_bounty_upper_range base_bounty
                number_of_reports_for_user
                structured_scopes(first: 100) {
                  edges { node { asset_identifier asset_type eligible_for_bounty eligible_for_submission instruction max_severity } }
                }
              }
            }
            pageInfo { endCursor hasNextPage }
          }
        }"""
        cursor = None
        if page > 1:
            cursor = base64.b64encode(f"offset:{(page - 1) * per_page}".encode()).decode()

        try:
            resp = await self.http.post(
                self.GRAPHQL_URL,
                json={"query": query, "variables": {"count": per_page, "cursor": cursor}},
            )
            if resp.status_code != 200:
                self.logger.error(f"GraphQL error {resp.status_code}")
                return []
            edges = resp.json().get("data", {}).get("teams", {}).get("edges", [])
            return [self._parse_team(e["node"]) for e in edges if e.get("node")]
        except Exception as e:
            self.logger.error(f"GraphQL fetch failed: {e}")
            return []

    def _parse_team(self, n: dict) -> BountyProgram:
        scopes = []
        for edge in n.get("structured_scopes", {}).get("edges", []):
            s = edge.get("node", {})
            scopes.append(ProgramScope(
                asset=s.get("asset_identifier", ""),
                asset_type=self._map_asset_type(s.get("asset_type", "")),
                in_scope=bool(s.get("eligible_for_submission")),
                instruction=s.get("instruction", ""),
            ))

        sla = n.get("most_recent_sla_snapshot") or {}
        return BountyProgram(
            id=n.get("_id", n.get("handle", "")),
            platform="hackerone",
            name=n.get("name", ""),
            handle=n.get("handle", ""),
            url=f"https://hackerone.com/{n.get('handle', '')}",
            min_bounty=float(n.get("base_bounty") or 0),
            max_bounty=float(n.get("top_bounty_upper_range") or 0),
            reports_resolved=int(n.get("number_of_reports_for_user") or 0),
            response_time_hours=float(sla.get("median_time_to_first_response") or 0) / 3600,
            resolution_time_hours=float(sla.get("median_time_to_resolution") or 0) / 3600,
            scope=scopes,
            state="open" if n.get("submission_state") != "disabled" else "paused",
        )

    def _parse_api(self, data: dict) -> list[BountyProgram]:
        programs = []
        for item in data.get("data", []):
            attrs = item.get("attributes", {})
            rels = item.get("relationships", {})
            scopes = []
            for si in rels.get("structured_scopes", {}).get("data", []):
                sa = si.get("attributes", {})
                scopes.append(ProgramScope(
                    asset=sa.get("asset_identifier", ""),
                    asset_type=self._map_asset_type(sa.get("asset_type", "")),
                    in_scope=bool(sa.get("eligible_for_submission")),
                ))
            programs.append(BountyProgram(
                id=item.get("id", ""),
                platform="hackerone",
                name=attrs.get("name", ""),
                handle=attrs.get("handle", ""),
                url=f"https://hackerone.com/{attrs.get('handle', '')}",
                min_bounty=float(attrs.get("meta", {}).get("base_bounty") or 0),
                max_bounty=float(attrs.get("meta", {}).get("top_bounty_upper_range") or 0),
                reports_resolved=int(attrs.get("number_of_resolved_reports") or 0),
                scope=scopes,
                state=attrs.get("submission_state", "open"),
            ))
        return programs
