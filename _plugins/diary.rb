# frozen_string_literal: true

module Jekyll
  module Diary
    # Split the rendered HTML only at dated headings. Each entry keeps its
    # original anchor, markup and lists, including ranges such as 8-21 ~ 9-14.
    def newest_diary_first(html)
      newest_sections(html, /^<h2\b[^>]*>(\d{4})-(\d{1,2})<\/h2>/) do |month|
        newest_sections(month, /^<h3\b[^>]*>(\d{4})-(\d{1,2})-(\d{1,2})\b/)
      end
    end

    private

    def newest_sections(html, heading)
      intro = +''
      sections = []
      current = intro
      html.each_line do |line|
        if (match = heading.match(line))
          current = +''
          sections << [match.captures.map { |n| -n.to_i }, sections.size, current]
        end
        current << line
      end
      sections.sort.each do |_, _, section|
        intro << (block_given? ? yield(section) : section)
      end
      intro
    end
  end
end

Liquid::Template.register_filter(Jekyll::Diary)
