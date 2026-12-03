<#import "template.ftl" as layout>

<#--
    The screen-size step's page, a default for every login theme: Keycloak loads it, and
    the script it runs, from this jar when the theme has no screen-resolution.ftl of its own.

    The page submits itself, with a script that comes with the page and not with a theme,
    so the step works on any theme. The form is not named screenResForm, the form the
    keycloak-amfa theme's script used to submit, so a theme that still runs a copy of that
    script does not submit the page a second time.
-->
<@layout.registrationLayout displayInfo=false; section>
    <#if section == "form">
        <form id="kc-screen-resolution-form" action="${url.loginAction}" method="post">
            <input id="screenRes" type="hidden" name="screenRes"/>
            <p id="kc-screen-resolution-wait" style="text-align: left;">${msg("amfaScreenResolutionWait")}</p>
            <noscript>
                <style>#kc-screen-resolution-wait { display: none; }</style>
                <p style="text-align: left;">${msg("amfaScreenResolutionNoScript")}</p>
            </noscript>
        </form>
        <script src="${url.resourcesPath}/js/screen-resolution.js"></script>
    </#if>
</@layout.registrationLayout>
