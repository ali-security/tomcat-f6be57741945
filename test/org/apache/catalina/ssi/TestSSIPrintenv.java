/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.ssi;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Test;

/*
 * The output of the printenv command is written into an HTML page so the
 * values of the variables (which may be controlled by the client, e.g. via
 * request headers or the query string) must be encoded.
 */
public class TestSSIPrintenv {

    private static final String XSS = "<script>alert('xss')</script>";

    @Test
    public void testValuesAreEncoded() {
        TesterSSIExternalResolver resolver = new TesterSSIExternalResolver();
        resolver.setVariableValue("QUERY_STRING_UNESCAPED", XSS);
        SSIMediator mediator = new SSIMediator(resolver, System.currentTimeMillis());

        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        SSIPrintenv printenv = new SSIPrintenv();
        printenv.process(mediator, "printenv", new String[0], new String[0], pw);
        pw.flush();
        String output = sw.toString();

        Assert.assertTrue(output, output.contains("QUERY_STRING_UNESCAPED="));
        Assert.assertFalse(output, output.contains("<script>"));
        Assert.assertTrue(output, output.contains("&lt;script&gt;"));
    }


    private static class TesterSSIExternalResolver implements SSIExternalResolver {

        private final Map<String,String> variables = new HashMap<>();

        @Override
        public void addVariableNames(Collection<String> variableNames) {
            variableNames.addAll(variables.keySet());
        }

        @Override
        public String getVariableValue(String name) {
            return variables.get(name);
        }

        @Override
        public void setVariableValue(String name, String value) {
            if (value == null) {
                variables.remove(name);
            } else {
                variables.put(name, value);
            }
        }

        @Override
        public Date getCurrentDate() {
            return new Date();
        }

        @Override
        public long getFileSize(String path, boolean virtual) {
            return -1;
        }

        @Override
        public long getFileLastModified(String path, boolean virtual) {
            return 0;
        }

        @Override
        public String getFileText(String path, boolean virtual) {
            return null;
        }

        @Override
        public void log(String message, Throwable throwable) {
            // NO-OP
        }
    }
}
