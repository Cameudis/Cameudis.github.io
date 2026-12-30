/**
 * post.js - Interactivity for Retro-Modern Blog Posts
 * 
 * Features:
 * - External links open in a new tab
 * - Table of Contents (TOC) Scroll-Spy (Refined)
 */

const postScript = document.currentScript;
const externalIconManifestUrl = postScript?.dataset.externalIconManifest;
const canonicalSiteUrl = postScript?.dataset.siteUrl;

const isExternalHttpLink = link => {
  try {
    const url = new URL(link.href, window.location.href);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
    if (url.hostname === window.location.hostname) return false;

    if (canonicalSiteUrl) {
      const canonicalUrl = new URL(canonicalSiteUrl);
      if (url.hostname === canonicalUrl.hostname) return false;
    }

    return true;
  } catch (_) {
    return false;
  }
};

document.addEventListener('DOMContentLoaded', () => {
  // 1. Code block chrome and copy controls
  const codeBlocks = Array.from(
    document.querySelectorAll('.post-content .highlight > pre > code')
  ).filter(code => !code.classList.contains('language-mermaid') && !code.closest('.language-mermaid'));
  const copyText = async text => {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return;
      } catch (error) {
        // Fall through for browsers that expose the API but deny permission.
      }
    }

    const textArea = document.createElement('textarea');
    textArea.value = text;
    textArea.setAttribute('readonly', '');
    textArea.style.position = 'fixed';
    textArea.style.opacity = '0';
    document.body.appendChild(textArea);
    textArea.select();
    const copied = document.execCommand('copy');
    textArea.remove();
    if (!copied) throw new Error('Copy command was rejected');
  };

  codeBlocks.forEach(code => {
    const highlight = code.closest('div.highlight');
    if (!highlight || highlight.dataset.codeFrameReady === 'true') return;

    const languageContainer = highlight.parentElement;
    const languageClass = languageContainer
      ? Array.from(languageContainer.classList).find(className => className.startsWith('language-'))
      : null;
    const language = languageClass ? languageClass.replace('language-', '') : 'code';
    const frame = languageContainer && languageContainer.classList.contains('highlighter-rouge')
      ? languageContainer
      : highlight;

    frame.classList.add('code-frame');
    highlight.dataset.codeFrameReady = 'true';

    const toolbar = document.createElement('div');
    toolbar.className = 'code-toolbar';

    const label = document.createElement('span');
    label.className = 'code-language';
    label.textContent = language === 'plaintext' ? 'TEXT' : language.toUpperCase();

    const copyButton = document.createElement('button');
    copyButton.className = 'code-copy-button';
    copyButton.type = 'button';
    copyButton.textContent = 'COPY';
    copyButton.setAttribute('aria-label', `Copy ${label.textContent} code`);

    copyButton.addEventListener('click', async () => {
      try {
        await copyText(code.textContent);
        copyButton.textContent = 'COPIED';
        copyButton.classList.add('is-copied');
      } catch (error) {
        copyButton.textContent = 'ERROR';
        copyButton.classList.add('is-error');
      }

      window.setTimeout(() => {
        copyButton.textContent = 'COPY';
        copyButton.classList.remove('is-copied', 'is-error');
      }, 1800);
    });

    toolbar.append(label, copyButton);
    frame.insertBefore(toolbar, highlight);
  });

  // 2. Open external links in a new tab and isolate their browsing context
  const externalLinks = Array.from(
    document.querySelectorAll('.post-content a[href]')
  ).filter(isExternalHttpLink);

  externalLinks.forEach(link => {
    link.target = '_blank';
    link.relList.add('noopener', 'noreferrer');
  });

  // 3. Locally cached favicons for ordinary external links
  const decorateExternalLinks = async () => {
    if (!externalIconManifestUrl) return;

    const links = externalLinks.filter(link => {
      if (link.closest('.link-preview, .github-repo-card, .static-tweet')) return false;
      if (link.querySelector('img, svg')) return false;

      return true;
    });
    if (links.length === 0) return;

    try {
      const response = await fetch(externalIconManifestUrl, { credentials: 'same-origin' });
      if (!response.ok) return;

      const manifest = await response.json();
      const iconBaseUrl = new URL('./', new URL(externalIconManifestUrl, window.location.href));

      links.forEach(link => {
        const host = new URL(link.href, window.location.href).hostname.toLowerCase();
        const filename = manifest.icons?.[host];
        if (!filename) return;

        const icon = document.createElement('img');
        icon.className = 'external-link-icon';
        icon.alt = '';
        icon.width = 14;
        icon.height = 14;
        icon.decoding = 'async';
        icon.fetchPriority = 'low';
        icon.setAttribute('aria-hidden', 'true');
        const markLoaded = () => link.classList.add('has-external-link-icon');
        icon.addEventListener('load', markLoaded, { once: true });
        icon.addEventListener('error', () => icon.remove(), { once: true });
        icon.src = new URL(filename, iconBaseUrl).href;
        link.prepend(icon);

        // A memory-cached image can finish before event delivery on some browsers.
        if (icon.complete && icon.naturalWidth > 0) markLoaded();
      });
    } catch (_) {
      // The existing external-link arrow remains the fallback.
    }
  };

  decorateExternalLinks();

  // 4. Table of Contents (TOC) Scroll-Spy
  const tocContainer = document.querySelector('.post-toc');
  const tocToggle = tocContainer?.querySelector('.toc-toggle');
  const tocLinks = document.querySelectorAll('.post-toc a[href^="#"]');
  const contentHeadings = [];

  if (tocContainer && tocToggle) {
    const setTocOpen = (open) => {
      tocContainer.classList.toggle('is-open', open);
      tocToggle.setAttribute('aria-expanded', String(open));
    };

    tocToggle.addEventListener('click', () => {
      setTocOpen(!tocContainer.classList.contains('is-open'));
    });

    tocLinks.forEach((link) => {
      link.addEventListener('click', () => {
        if (window.matchMedia('(max-width: 600px) and (hover: none) and (pointer: coarse)').matches) {
          setTocOpen(false);
        }
      });
    });
  }

  if (tocLinks.length > 0 && tocContainer) {
    let currentActiveLink = null;

    // Collect headings and their corresponding TOC links
    tocLinks.forEach(link => {
      const id = decodeURIComponent(link.getAttribute('href').substring(1));
      const heading = document.getElementById(id);
      if (heading) {
        contentHeadings.push({ heading, link });
      }
    });

    const highlightToc = () => {
      // A diary heading may have a positioned ancestor inside the post.
      let activeItem = null;

      // Find the most recent heading that has passed the scroll threshold
      for (let i = 0; i < contentHeadings.length; i++) {
        if (contentHeadings[i].heading.getBoundingClientRect().top <= 120) {
          activeItem = contentHeadings[i];
        } else {
          // Headings are sorted by position, so we can stop here
          break;
        }
      }

      if ((activeItem?.link ?? null) === currentActiveLink) return;
      currentActiveLink = activeItem?.link ?? null;

      // Update the active link and expand only its top-level section. On
      // narrower layouts CSS keeps all subsections visible.
      tocLinks.forEach(link => link.classList.remove('active'));
      const activeSection = activeItem
        ? activeItem.link.closest('.post-toc > ul > li')
        : null;
      tocContainer.querySelectorAll(':scope > ul > li').forEach(item => {
        item.classList.toggle('is-expanded', item === activeSection);
        item.classList.toggle('is-current', item === activeSection);
      });

      if (activeItem) {
        activeItem.link.classList.add('active');

        // Keep the current item visible inside a long floating TOC without
        // moving the page itself.
        if (['fixed', 'sticky'].includes(getComputedStyle(tocContainer).position)) {
          const tocRect = tocContainer.getBoundingClientRect();
          const linkRect = activeItem.link.getBoundingClientRect();
          if (linkRect.top < tocRect.top || linkRect.bottom > tocRect.bottom) {
            tocContainer.scrollTo({
              top: tocContainer.scrollTop + linkRect.top - tocRect.top - tocRect.height / 2,
              behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'
            });
          }
        }
      }
    };

    // Scroll listener with simple throttling
    let isScrolling = false;
    window.addEventListener('scroll', () => {
      if (!isScrolling) {
        window.requestAnimationFrame(() => {
          highlightToc();
          isScrolling = false;
        });
        isScrolling = true;
      }
    }, { passive: true });

    window.addEventListener('resize', highlightToc);
    // Initial highlight
    highlightToc();
  }
});
