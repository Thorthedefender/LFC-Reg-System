"""Distinct Android staff proof audience on explicitly isolated provider routes."""
ANDROID_STAFF_AUDIENCE="lfc-reg-android-staff-api"
ANDROID_STAFF_ROUTE="android-staff"
LEGACY_STAFF_ROUTE="staff"


class StaffRouteProof:
    """Introspect through trusted issuer; native proof must target exactly one audience."""
    def __init__(self,trust,introspector):
        self.trust,self.introspector=trust,introspector
        self.route=ANDROID_STAFF_ROUTE if trust.audience==ANDROID_STAFF_AUDIENCE else LEGACY_STAFF_ROUTE

    def inspect(self,token):
        claims=self.introspector.inspect(token)
        if type(claims) is not dict:return {"active":False}
        raw=claims.get("aud")
        aud=[raw] if type(raw) is str else raw
        if type(aud) is not list:return {"active":False}
        if self.route==ANDROID_STAFF_ROUTE:
            if aud!=[ANDROID_STAFF_AUDIENCE]:return {"active":False}
        elif ANDROID_STAFF_AUDIENCE in aud:
            # A multi-audience native proof is never accepted by the legacy staff route.
            return {"active":False}
        return claims
