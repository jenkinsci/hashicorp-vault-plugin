package com.datapipe.jenkins.vault.credentials.common;

import hudson.model.FreeStyleProject;
import java.util.Collections;
import java.util.Set;
import org.jenkinsci.plugins.credentialsbinding.impl.SecretBuildWrapper;
import org.junit.Rule;
import org.junit.Test;
import org.jvnet.hudson.test.JenkinsRule;

import static org.junit.Assert.assertEquals;

public class VaultSSHUserPrivateKeyBindingTest {

    @Rule
    public JenkinsRule j = new JenkinsRule();

    @Test
    public void shouldKeepVariableNamesWhenJobIsSaved() throws Exception {
        FreeStyleProject project = j.createFreeStyleProject();
        project.getBuildWrappersList().add(new SecretBuildWrapper(Collections.singletonList(
            new VaultSSHUserPrivateKeyBinding("SSH_USER", "SSH_KEY", "SSH_PASS", "id"))));

        j.configRoundtrip(project);

        assertEquals(Set.of("SSH_USER", "SSH_KEY", "SSH_PASS"), project.getBuildWrappersList()
            .get(SecretBuildWrapper.class).getBindings().get(0).variables());
    }
}
