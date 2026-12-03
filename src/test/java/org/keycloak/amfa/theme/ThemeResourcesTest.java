/*
 * SPDX-License-Identifier: Apache-2.0
 */
package org.keycloak.amfa.theme;

import org.junit.jupiter.api.Test;
import org.keycloak.amfa.authenticator.screenresolution.ScreenResolutionAuthenticator;

import java.io.IOException;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The extension's pages, emails and texts work on every theme. They used to live
 * in the keycloak-amfa theme only, so on any other login theme the screen-size
 * step and the email code page failed with a server error, and on any other
 * email theme the email with the code was not sent. Keycloak gives what an
 * extension jar has under theme-resources to every theme that has no copy of
 * its own.
 */
class ThemeResourcesTest {

    private static final String TEMPLATES = "theme-resources/templates/";
    private static final String OLD_THEME = "theme/keycloak-amfa/";

    /** Keycloak's own message keys the templates use, defined by every theme. */
    private static final Set<String> KEYCLOAK_KEYS = Set.of("doSubmit");

    private static String read(String path) throws IOException {
        try (InputStream in = ThemeResourcesTest.class.getClassLoader().getResourceAsStream(path)) {
            assertNotNull(in, path + " is not in the jar");
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static boolean inJar(String path) {
        return ThemeResourcesTest.class.getClassLoader().getResource(path) != null;
    }

    @Test
    void everyPageAndEmailIsADefaultForEveryTheme() {
        for (String template : List.of(
                ScreenResolutionAuthenticator.SCREEN_RESOLUTION_FORM,
                "login-mfa-email.ftl",
                "html/mfa-email-otp.ftl",
                "text/mfa-email-otp.ftl",
                "html/adaptiveauth-login-notification.ftl",
                "text/adaptiveauth-login-notification.ftl")) {
            assertTrue(inJar(TEMPLATES + template), template + " is not a default for every theme");
        }
        assertTrue(inJar("theme-resources/resources/js/screen-resolution.js"));
        assertTrue(inJar("theme-resources/messages/messages_en.properties"));
    }

    /**
     * The keycloak-amfa theme stays for realms that use it, but keeps no copy of
     * its own: a theme's copy wins over the defaults, and an old copy would keep
     * waiting for the script that is gone.
     */
    @Test
    void theOldThemeKeepsNoCopyThatWouldWinOverTheDefaults() {
        for (String path : List.of(
                "login/screen-resolution.ftl",
                "login/login-mfa-email.ftl",
                "login/resources/js/index.js",
                "login/messages/messages_en.properties",
                "email/html/mfa-email-otp.ftl",
                "email/text/mfa-email-otp.ftl",
                "email/messages/messages_en.properties")) {
            assertNull(ThemeResourcesTest.class.getClassLoader().getResource(OLD_THEME + path), path);
        }
        assertTrue(inJar(OLD_THEME + "login/theme.properties"));
        assertTrue(inJar(OLD_THEME + "email/theme.properties"));
    }

    @Test
    void theScreenSizePageSendsTheSizeUnderTheNameTheStepReads() throws IOException {
        String page = read(TEMPLATES + ScreenResolutionAuthenticator.SCREEN_RESOLUTION_FORM);
        assertTrue(page.contains("<input id=\"" + ScreenResolutionAuthenticator.SCREEN_RES_PARAM
                + "\" type=\"hidden\" name=\"" + ScreenResolutionAuthenticator.SCREEN_RES_PARAM + "\"/>"), page);
        assertTrue(page.contains("action=\"${url.loginAction}\" method=\"post\""), page);
    }

    /**
     * The script is a file the jar gives every theme, loaded after the form. It is
     * not written in the page: a realm whose Content Security Policy allows scripts
     * from its own origin only would not run it, and the login would wait forever.
     */
    @Test
    void theScreenSizePageSubmitsItselfWithTheScriptTheJarShips() throws IOException {
        String page = read(TEMPLATES + ScreenResolutionAuthenticator.SCREEN_RESOLUTION_FORM);
        String tag = "<script src=\"${url.resourcesPath}/js/screen-resolution.js\"></script>";
        assertTrue(page.indexOf(tag) > page.indexOf("</form>"), "the script runs after the form is on the page");
        assertEquals(page.indexOf("<script"), page.lastIndexOf("<script"), "no script is written in the page");

        String script = read("theme-resources/resources/js/screen-resolution.js");
        assertTrue(script.contains(
                "getElementById(\"screenRes\").value = window.screen.width + \"x\" + window.screen.height"), script);
        assertTrue(script.contains("getElementById(\"kc-screen-resolution-form\").submit()"), script);
    }

    /** A theme that still runs the old script submits a form of that name; two submits of one step can end the login. */
    @Test
    void theOldScriptDoesNotSubmitThePageASecondTime() throws IOException {
        assertFalse(read(TEMPLATES + ScreenResolutionAuthenticator.SCREEN_RESOLUTION_FORM).contains("id=\"screenResForm\""));
    }

    /** Without JavaScript the page says why the login does not go on, instead of waiting forever. */
    @Test
    void aBrowserWithoutJavaScriptIsToldWhy() throws IOException {
        String page = read(TEMPLATES + ScreenResolutionAuthenticator.SCREEN_RESOLUTION_FORM);
        int noscript = page.indexOf("<noscript>");
        assertTrue(noscript > 0, page);
        assertTrue(page.indexOf("msg(\"amfaScreenResolutionNoScript\")") > noscript, page);
    }

    /** A key the texts lack shows up on the page or in the email as the key itself. */
    @Test
    void everyTextThePagesAndEmailsUseIsDefined() throws IOException {
        Properties texts = new Properties();
        texts.load(new StringReader(read("theme-resources/messages/messages_en.properties")));

        Pattern msg = Pattern.compile("msg\\(\"([^\"]+)\"");
        for (String template : List.of(ScreenResolutionAuthenticator.SCREEN_RESOLUTION_FORM, "login-mfa-email.ftl")) {
            Matcher m = msg.matcher(read(TEMPLATES + template));
            while (m.find()) {
                String key = m.group(1);
                assertTrue(texts.containsKey(key) || KEYCLOAK_KEYS.contains(key), template + " uses " + key);
            }
        }
        // Keys the authenticators pass to Keycloak: the email's subject and the page's errors.
        for (String key : List.of("mfaOTPSubject", "mfaCodeLimitReached", "mfaNoMoreCodes")) {
            assertTrue(texts.containsKey(key), key);
        }
    }
}
