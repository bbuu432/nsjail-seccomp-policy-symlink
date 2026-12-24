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
package org.apache.wicket.contrib.markup.html.velocity;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;

import org.apache.wicket.MarkupContainer;
import org.apache.wicket.markup.IMarkupResourceStreamProvider;
import org.apache.wicket.markup.html.WebPage;
import org.apache.wicket.model.Model;
import org.apache.wicket.util.resource.IResourceStream;
import org.apache.wicket.util.resource.StringResourceStream;
import org.apache.wicket.util.tester.WicketTester;
import org.apache.wicket.velocity.markup.html.VelocityPanel;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Tests that Velocity errors shown by the panel are escaped.
 */
class VelocityPanelErrorEscapingTest
{
	private static final String MARKUP = "<img src=x onerror=alert(1)>";

	private WicketTester tester;

	@BeforeEach
	void before()
	{
		tester = new WicketTester();
	}

	@AfterEach
	void after()
	{
		tester.destroy();
	}

	@Test
	void errorMessageIsEscaped()
	{
		tester.startPage(ErrorPage.class);

		String response = tester.getLastResponseAsString();
		assertFalse(response.contains(MARKUP), "Velocity error was written as markup");
		assertTrue(response.contains("&lt;img src=x onerror=alert(1)&gt;"),
			"Velocity error was not escaped");
	}

	/**
	 * A value whose property access fails with a message that carries markup.
	 */
	public static class FailingValue implements Serializable
	{
		private static final long serialVersionUID = 1L;

		public String getMessage()
		{
			throw new IllegalArgumentException(MARKUP);
		}
	}

	/**
	 * A page showing the error of a Velocity panel.
	 */
	public static class ErrorPage extends WebPage implements IMarkupResourceStreamProvider
	{
		private static final long serialVersionUID = 1L;

		public ErrorPage()
		{
			Map<String, Object> values = new HashMap<>();
			values.put("value", new FailingValue());
			add(VelocityPanel.forTemplateResource("velocityPanel", new Model<>(values),
				new StringResourceStream("$value.message")));
		}

		@Override
		public IResourceStream getMarkupResourceStream(MarkupContainer container,
			Class<?> containerClass)
		{
			return new StringResourceStream(
				"<html><body><div wicket:id=\"velocityPanel\"></div></body></html>");
		}
	}
}
