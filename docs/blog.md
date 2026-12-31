---
layout: default
title: Blog
description: "Posts on CA trust stores, including Chrome's March 2027 P-256 CA distrust, Safari versus git and curl on macOS, distrusting a root on Linux, and limited PEM bundles."
nav_order: 10
redirect_from:
  - /blog/
---

# Blog

{% for post in site.posts %}
- [{{ post.title }}]({{ post.url | relative_url }}) — {{ post.date | date: "%Y-%m-%d" }}
{% endfor %}

[← Home](index.md)
